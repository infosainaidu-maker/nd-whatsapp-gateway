"""Real WhatsApp Web QR session manager backed by Playwright + Chrome/Edge.

IMPORTANT:
- This module uses unofficial WhatsApp Web browser automation for authorized
  prototype/testing integrations only.
- It NEVER generates fake QR codes, fake connection states, or fake delivery results.
- All Playwright operations run on a single dedicated worker thread to satisfy
  Playwright's thread-affinity requirement.
"""

from __future__ import annotations

import base64
import os
import queue
import shutil
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config import WA_SESSION_DIR


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def detect_available_browser() -> dict[str, Any]:
    """Detect whether Playwright and a real Chrome/Edge/Chromium binary exist."""
    playwright_ok = False
    playwright_err = None
    try:
        import playwright.sync_api  # noqa: F401
        playwright_ok = True
    except Exception as exc:
        playwright_err = str(exc)

    candidates = [
        ("chrome", Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")),
        ("chrome", Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe")),
        ("msedge", Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe")),
        ("msedge", Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")),
        ("chromium", Path("/usr/bin/chromium")),
        ("chromium", Path("/usr/bin/chromium-browser")),
        ("chrome", Path("/usr/bin/google-chrome")),
    ]
    found: list[dict[str, str]] = []
    for channel, path in candidates:
        if path.is_file() and not any(x["channel"] == channel for x in found):
            found.append({"channel": channel, "path": str(path)})

    # Check Playwright's bundled chromium cache on both Windows & Linux/Docker
    pw_dirs = [
        os.environ.get("PLAYWRIGHT_BROWSERS_PATH", ""),
        "/ms-playwright",
        str(Path.home() / ".cache" / "ms-playwright"),
    ]
    if os.environ.get("LOCALAPPDATA"):
        pw_dirs.append(str(Path(os.environ["LOCALAPPDATA"]) / "ms-playwright"))

    for d in pw_dirs:
        if not d:
            continue
        ms_pw = Path(d)
        if ms_pw.is_dir() and any(ms_pw.glob("chromium-*")):
            if not any(x["channel"] == "chromium" for x in found):
                found.append({"channel": "chromium", "path": str(ms_pw)})
            break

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
    """Thread-safe manager for a single real WhatsApp Web browser session."""

    def __init__(self, session_dir: Path = WA_SESSION_DIR, get_setting=None, set_setting=None) -> None:
        self.session_dir = Path(session_dir)
        self.session_dir.mkdir(parents=True, exist_ok=True)
        self._get_setting = get_setting or (lambda k, d="": d)
        self._set_setting = set_setting or (lambda updates: None)

        self._lock = threading.RLock()
        self._cmd_queue: queue.Queue[_Command] = queue.Queue()
        self._stop_event = threading.Event()
        self._worker: threading.Thread | None = None
        self._desired_connected = str(self._get_setting("wa_desired_connected", "false")).lower() in ("1", "true", "yes")
        self._reconnect_attempts = 0
        self._next_reconnect_at = 0.0

        self._env_info = detect_available_browser()
        self._state: dict[str, Any] = {
            "connection_status": "disconnected",  # disconnected | launching | qr_ready | authenticating | connected | reconnecting | error
            "session_status": "inactive",         # inactive | pending_qr | active | expired | logged_out | error
            "reconnection_status": "idle",        # idle | attempting | connected | failed
            "qr_data_url": None,
            "qr_updated_at": None,
            "pairing_code": None,
            "pairing_phone": None,
            "connected_at": None,
            "last_checked_at": None,
            "last_error": None,
            "browser_channel": None,
            "browser_engine_ready": self._env_info["ready"],
            "available_browsers": self._env_info["browsers"],
            "playwright_installed": self._env_info["playwright_installed"],
            "session_dir_exists": self.session_dir.exists(),
            "session_has_data": any(self.session_dir.iterdir()),
            "unofficial_notice": (
                "Unofficial WhatsApp Web QR prototype for authorized testing only. "
                "Requires an active WhatsApp mobile scan. Sessions may expire or disconnect, "
                "and heavy automated messaging may violate WhatsApp Terms of Service."
            ),
            "events": [],
        }
        self._add_event("info", "Gateway initialized. WhatsApp session is currently disconnected.")

    def _add_event(self, level: str, message: str) -> None:
        with self._lock:
            events = self._state["events"]
            events.insert(0, {"ts": _utc_now(), "level": level, "message": message})
            del events[40:]

    def _set_state(self, **kwargs: Any) -> None:
        with self._lock:
            self._state.update(kwargs)
            self._state["last_checked_at"] = _utc_now()
            self._state["session_has_data"] = self.session_dir.exists() and any(self.session_dir.iterdir())

    def get_status(self, include_qr: bool = True) -> dict[str, Any]:
        with self._lock:
            snap = dict(self._state)
            snap["events"] = list(self._state["events"])
            if not include_qr:
                snap["qr_data_url"] = None
            return snap

    def is_connected(self) -> bool:
        with self._lock:
            return self._state["connection_status"] == "connected"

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

    def connect(self) -> dict[str, Any]:
        """Start real WhatsApp Web browser session and persist desired-connected state."""
        self._desired_connected = True
        self._reconnect_attempts = 0
        self._next_reconnect_at = 0.0
        try:
            self._set_setting({"wa_desired_connected": "true"})
        except Exception:
            pass

        self._env_info = detect_available_browser()
        self._set_state(
            browser_engine_ready=self._env_info["ready"],
            available_browsers=self._env_info["browsers"],
            playwright_installed=self._env_info["playwright_installed"],
        )
        if not self._env_info["ready"]:
            msg = (
                "No supported browser engine available for real WhatsApp Web QR authentication. "
                "Install Playwright and Google Chrome or Microsoft Edge on this host."
            )
            self._set_state(
                connection_status="error",
                session_status="error",
                reconnection_status="failed",
                last_error=msg,
                qr_data_url=None,
            )
            self._add_event("error", msg)
            return self.get_status()

        with self._lock:
            if self._state["connection_status"] in ("connected", "launching", "qr_ready", "authenticating"):
                return self.get_status()
        self._set_state(
            connection_status="launching",
            session_status="pending_qr",
            reconnection_status="attempting",
            last_error=None,
            qr_data_url=None,
        )
        self._add_event("info", "Starting real WhatsApp Web browser session...")
        try:
            self._dispatch("connect", timeout=20.0)
        except Exception as exc:
            err = f"Failed to start WhatsApp Web session: {exc}"
            self._set_state(
                connection_status="error",
                session_status="error",
                reconnection_status="failed",
                last_error=err,
            )
            self._add_event("error", err)
        return self.get_status()

    def disconnect(self, clear_session: bool = False) -> dict[str, Any]:
        """Explicitly disconnect the session and disable auto-reconnect until next Connect."""
        self._desired_connected = False
        self._reconnect_attempts = 0
        self._next_reconnect_at = 0.0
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
            connected_at=None,
            last_error=None,
        )
        self._add_event(
            "info",
            "WhatsApp session disconnected and local profile cleared."
            if clear_session
            else "WhatsApp session disconnected.",
        )
        return self.get_status()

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

    def heal_session(self) -> dict[str, Any]:
        """Manually trigger the built-in Auto-Solver to clear overlays and recover the session."""
        self._add_event("info", "Auto-Solver triggered manually by administrator.")
        try:
            self._dispatch("heal", timeout=35.0)
        except Exception as exc:
            self._add_event("warning", f"Auto-Solver warning: {exc}")
        return self.get_status()

    def get_live_preview_png(self) -> bytes | None:
        """Capture a real live screenshot of the active WhatsApp Web tab."""
        with self._lock:
            alive = self._worker is not None and self._worker.is_alive()
        if not alive:
            return None
        try:
            return self._dispatch("screenshot", timeout=12.0)
        except Exception:
            return None

    def request_pairing_code(self, phone_digits: str) -> dict[str, Any]:
        """Request WhatsApp Web's official 8-character Link-with-Phone-Number code."""
        self._desired_connected = True
        try:
            self._set_setting({"wa_desired_connected": "true"})
        except Exception:
            pass
        if not self.get_status(include_qr=False).get("browser_engine_ready"):
            return {"ok": False, "error": "browser_not_ready", "message": "Playwright/Chrome/Edge is not available."}
        try:
            with self._lock:
                st = self._state["connection_status"]
            if st == "connected":
                return {"ok": False, "error": "already_connected", "message": "WhatsApp is already connected."}
            if st in ("disconnected", "error"):
                self.connect()
                time.sleep(3.0)
            res = self._dispatch("pairing_code", {"phone": phone_digits}, timeout=40.0)
            return res
        except Exception as exc:
            return {"ok": False, "error": "pairing_failed", "message": str(exc)}

    def send_message(self, recipient_digits: str, message: str) -> dict[str, Any]:
        """Send a real WhatsApp message with automatic self-healing retry on transient errors."""
        if not self.is_connected():
            return {
                "ok": False,
                "error_code": "whatsapp_not_connected",
                "error": (
                    "WhatsApp session is not connected. Open Dashboard -> WhatsApp Connection "
                    "and authenticate with your real WhatsApp mobile QR scan first."
                ),
            }
        timeout = max(20.0, float(self._get_setting("wa_send_timeout_seconds", "35") or 35))
        recoverable = {"send_timeout", "browser_closed", "send_exception"}
        try:
            res = self._dispatch(
                "send_message",
                {"recipient": recipient_digits, "message": message},
                timeout=timeout + 15.0,
            )
            if not res.get("ok") and res.get("error_code") in recoverable:
                self._add_event("warning", f"Auto-Solver: '{res.get('error_code')}' detected on message send. Healing & retrying once...")
                try:
                    self._dispatch("heal", timeout=30.0)
                except Exception:
                    pass
                res = self._dispatch(
                    "send_message",
                    {"recipient": recipient_digits, "message": message},
                    timeout=timeout + 15.0,
                )
                if res.get("ok"):
                    self._add_event("success", f"Auto-Solver recovered and delivered message to +{recipient_digits}!")
            return res
        except Exception as exc:
            return {
                "ok": False,
                "error_code": "send_failed",
                "error": str(exc),
            }

    def send_document(
        self,
        recipient_digits: str,
        file_path: str,
        caption: str = "",
        filename: str = "document.pdf",
        media_kind: str = "document",
    ) -> dict[str, Any]:
        """Send a real image or document attachment with state-aware, duplicate-safe handling."""
        if not self.is_connected():
            return {
                "ok": False,
                "status": "failed",
                "error_code": "whatsapp_not_connected",
                "error": (
                    "WhatsApp session is not connected. Connect via WhatsApp Connection QR scan "
                    "before sending attachments."
                ),
                "states": {
                    "file_selected": True,
                    "file_attached": False,
                    "preview_loaded": False,
                    "send_attempted": False,
                    "message_in_chat": False,
                    "delivery_confirmed": False,
                },
            }
        timeout = max(25.0, float(self._get_setting("wa_send_timeout_seconds", "35") or 35))
        # Only retry when failure happened BEFORE send_attempted (never retry uncertain sends!)
        pre_send_recoverable = {
            "chat_open_timeout",
            "attach_failed",
            "preview_timeout",
            "browser_closed",
        }
        payload = {
            "recipient": recipient_digits,
            "file_path": str(file_path),
            "caption": caption or "",
            "filename": filename or "document.pdf",
            "media_kind": media_kind if media_kind in ("image", "document") else "document",
        }
        try:
            res = self._dispatch(
                "send_document",
                payload,
                timeout=max(95.0, timeout + 45.0),
            )
            if (
                not res.get("ok")
                and res.get("error_code") in pre_send_recoverable
                and not (res.get("states") or {}).get("send_attempted")
            ):
                self._add_event(
                    "warning",
                    f"Auto-Solver: '{res.get('error_code')}' before send on '{filename}'. Healing browser & retrying once...",
                )
                try:
                    self._dispatch("heal", timeout=35.0)
                except Exception:
                    pass
                res = self._dispatch(
                    "send_document",
                    payload,
                    timeout=max(95.0, timeout + 45.0),
                )
                if res.get("ok"):
                    self._add_event("success", f"Auto-Solver recovered and delivered '{filename}' to +{recipient_digits}!")
            return res
        except Exception as exc:
            return {
                "ok": False,
                "status": "failed",
                "error_code": "document_send_failed",
                "error": str(exc),
            }

    def shutdown(self) -> None:
        self._stop_event.set()
        with self._lock:
            alive = self._worker is not None and self._worker.is_alive()
        if alive:
            try:
                self._dispatch("disconnect", {"clear_session": False}, timeout=8.0)
            except Exception:
                pass

    # ---------- Dedicated Playwright Thread ----------

    def _pick_browser_channel(self) -> str | None:
        preferred = (self._get_setting("wa_browser_channel", "auto") or "auto").strip().lower()
        available = [b["channel"] for b in self._env_info.get("browsers", [])]
        if preferred in ("chrome", "msedge") and preferred in available:
            return preferred
        if preferred == "chromium" and "chromium" in available:
            return None  # Playwright default bundled chromium
        if "chrome" in available:
            return "chrome"
        if "msedge" in available:
            return "msedge"
        return None

    def _run_worker(self) -> None:
        from playwright.sync_api import sync_playwright

        pw = None
        context = None
        page = None
        last_poll = 0.0
        lost_connected_ticks = 0

        def close_browser() -> None:
            nonlocal context, page, pw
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

        def open_browser() -> None:
            nonlocal pw, context, page
            close_browser()
            self.session_dir.mkdir(parents=True, exist_ok=True)
            channel = self._pick_browser_channel()
            headless_setting = (self._get_setting("wa_headless", "true") or "true").lower()
            headless = headless_setting in ("1", "true", "yes")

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
                    "--no-first-run",
                    "--mute-audio",
                    "--disable-blink-features=AutomationControlled",
                ],
                "viewport": {"width": 1280, "height": 860},
                "user_agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/131.0.0.0 Safari/537.36"
                ),
            }
            if channel:
                launch_kwargs["channel"] = channel

            context = pw.chromium.launch_persistent_context(**launch_kwargs)
            page = context.pages[0] if context.pages else context.new_page()
            # Auto-accept "Leave site?" / beforeunload dialogs so headless sends never hang
            try:
                page.on("dialog", lambda d: d.accept())
            except Exception:
                pass
            self._set_state(
                browser_channel=channel or "chromium",
                connection_status="launching",
                session_status="pending_qr",
                reconnection_status="attempting",
                last_error=None,
            )
            self._add_event(
                "info",
                f"Browser ({channel or 'chromium'}, headless={headless}) launched. Loading web.whatsapp.com...",
            )
            page.goto("https://web.whatsapp.com", wait_until="domcontentloaded", timeout=45000)

        def inspect_page() -> None:
            nonlocal page, lost_connected_ticks
            if page is None or page.is_closed():
                return
            try:
                # 1. Check authenticated chat list markers (broadened for latest WhatsApp Web UI)
                logged_in_selectors = [
                    "#pane-side",
                    "#side",
                    '[data-testid="chat-list"]',
                    '[aria-label="Chat list"]',
                    'header[data-testid="chatlist-header"]',
                    'button[aria-label="New chat"]',
                    'div[aria-label="Search input textbox"]',
                ]
                is_logged_in = False
                for sel in logged_in_selectors:
                    loc = page.locator(sel)
                    try:
                        if loc.count() > 0 and loc.first.is_visible():
                            is_logged_in = True
                            break
                    except Exception:
                        continue

                if is_logged_in:
                    lost_connected_ticks = 0
                    with self._lock:
                        was_connected = self._state["connection_status"] == "connected"
                        connected_at = self._state["connected_at"] or _utc_now()
                    self._set_state(
                        connection_status="connected",
                        session_status="active",
                        reconnection_status="connected",
                        qr_data_url=None,
                        qr_updated_at=None,
                        pairing_code=None,
                        connected_at=connected_at,
                        last_error=None,
                    )
                    if not was_connected:
                        self._add_event("success", "Real WhatsApp Web session authenticated and connected.")
                    return

                # 1b. Check post-scan "Loading your chats" / syncing screen
                try:
                    loading_loc = page.locator('text=/Loading your chats|Organizing messages|Syncing/i')
                    if loading_loc.count() > 0 and loading_loc.first.is_visible():
                        self._set_state(
                            connection_status="authenticating",
                            session_status="pending_qr",
                            reconnection_status="attempting",
                            qr_data_url=None,
                            last_error=None,
                        )
                        return
                except Exception:
                    pass

                # 2. Fast QR extraction via canvas.toDataURL() (<5ms, zero screenshot blocking!)
                data_url = None
                qr_selectors = [
                    'div[data-ref] canvas',
                    'canvas[aria-label*="Scan" i]',
                    'canvas[aria-label*="QR" i]',
                    'canvas',
                ]
                for sel in qr_selectors:
                    loc = page.locator(sel)
                    try:
                        if loc.count() > 0:
                            el = loc.first
                            if el.is_visible():
                                res_url = el.evaluate(
                                    """c => {
                                        if (!c || c.width < 120 || c.height < 120) return null;
                                        try { return c.toDataURL('image/png'); } catch (e) { return null; }
                                    }"""
                                )
                                if res_url and str(res_url).startswith("data:image/png;base64,"):
                                    data_url = str(res_url)
                                    break
                    except Exception:
                        continue

                # Fallback to screenshot only if toDataURL was unavailable
                if not data_url:
                    for sel in qr_selectors:
                        loc = page.locator(sel)
                        try:
                            if loc.count() > 0 and loc.first.is_visible():
                                box = loc.first.bounding_box()
                                if box and box["width"] >= 140 and box["height"] >= 140:
                                    qr_bytes = loc.first.screenshot(type="png", timeout=3000)
                                    data_url = "data:image/png;base64," + base64.b64encode(qr_bytes).decode("ascii")
                                    break
                        except Exception:
                            continue

                if data_url:
                    with self._lock:
                        changed = self._state["qr_data_url"] != data_url
                    if changed:
                        self._set_state(
                            connection_status="qr_ready",
                            session_status="pending_qr",
                            reconnection_status="idle",
                            qr_data_url=data_url,
                            qr_updated_at=_utc_now(),
                            connected_at=None,
                            last_error=None,
                        )
                        self._add_event(
                            "info",
                            "Live QR code captured from web.whatsapp.com. Scan with WhatsApp -> Linked Devices.",
                        )
                    else:
                        self._set_state(last_error=None)
                    return

                # 3. Check if QR expired / reload prompt visible
                reload_btn = page.locator('[data-testid="refresh-large"], button:has-text("Reload QR")')
                if reload_btn.count() > 0 and reload_btn.first.is_visible():
                    self._add_event("warning", "QR code expired on WhatsApp Web. Requesting a fresh QR code...")
                    try:
                        reload_btn.first.click(timeout=3000)
                    except Exception:
                        pass
                    return

                # 4. Otherwise page is still loading / authenticating (use hysteresis so sends never flicker disconnected)
                with self._lock:
                    cur_status = self._state["connection_status"]
                if cur_status == "connected":
                    lost_connected_ticks += 1
                    if lost_connected_ticks >= 3:
                        self._set_state(
                            connection_status="reconnecting",
                            session_status="pending_qr",
                            reconnection_status="attempting",
                        )
                        self._add_event("warning", "WhatsApp Web DOM lost for 3 polls; re-verifying session...")
                elif cur_status in ("launching", "qr_ready"):
                    lost_connected_ticks = 0
                    # Keep checking without faking QR
                    self._set_state(last_error=None)

            except Exception as exc:
                self._set_state(
                    connection_status="error",
                    session_status="error",
                    reconnection_status="failed",
                    last_error=f"Session monitor error: {exc}",
                )

        def _count_outgoing_messages() -> int:
            """Count real outgoing message bubbles currently rendered in the active chat."""
            try:
                return page.evaluate(
                    """() => {
                        const els = new Set();
                        document.querySelectorAll('div.message-out, [data-id^="true_"]').forEach(e => els.add(e));
                        return els.size;
                    }"""
                )
            except Exception:
                return 0

        def _save_diag_screenshot(name: str = "last_doc_error.png") -> str | None:
            try:
                out_path = self.session_dir.parent / name
                page.screenshot(path=str(out_path), full_page=False, timeout=5000)
                return str(out_path)
            except Exception:
                return None

        def _count_send_buttons() -> int:
            total = 0
            for sel in ('button[aria-label="Send"]', 'div[role="button"][aria-label="Send"]', 'span[data-icon="wds-ic-send-filled"]'):
                try:
                    c = page.locator(sel).count()
                    if c > total:
                        total = c
                except Exception:
                    pass
            return total

        def _composer_text() -> str:
            for sel in ('footer div[contenteditable="true"]', 'div[contenteditable="true"][data-tab="10"]'):
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0 and loc.first.is_visible():
                        return (loc.first.inner_text() or "").strip()
                except Exception:
                    continue
            return ""

        def _has_media_preview(filename: str = "") -> bool:
            """Strict check for WhatsApp Web's actual document/media preview overlay.

            NOTE: Do NOT match generic wds-ic-send-filled here because the normal
            chat footer Send button also uses it in newer WhatsApp Web builds.
            """
            preview_selectors = [
                'div[data-testid="media-caption-input-container"]',
                'div[contenteditable="true"][aria-label*="caption" i]',
                'div[contenteditable="true"][aria-placeholder*="caption" i]',
                'div[data-testid="media-editor-container"]',
                'div[role="dialog"] button[aria-label="Send"]',
                'div[role="dialog"] div[role="button"][aria-label="Send"]',
                # Dialog-scoped send icons (WhatsApp Web preview overlay green button)
                'div[role="dialog"] span[data-icon="wds-ic-send-filled"]',
                'div[role="dialog"] span[data-icon="send"]',
            ]
            for sel in preview_selectors:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0 and loc.last.is_visible():
                        # Verify this is actually a preview overlay, not just a send button
                        el = loc.last
                        box = el.bounding_box()
                        if box and box["width"] > 8 and box["height"] > 8:
                            # Check it's not inside a message bubble or footer
                            try:
                                closest_footer = el.evaluate(
                                    "el => !!el.closest('footer')"
                                )
                                closest_bubble = el.evaluate(
                                    "el => !!el.closest('div.message-out, div.message-in')"
                                )
                                if not closest_footer and not closest_bubble:
                                    return True
                            except Exception:
                                # If we can't determine context, assume it's a preview
                                return True
                except Exception:
                    continue
            if filename:
                try:
                    # Check if the attached filename is visibly shown in an overlay (outside message bubbles)
                    found = page.evaluate(
                        """(fname) => {
                            const els = document.querySelectorAll('span, div');
                            for (const el of els) {
                                if (el.children.length > 0) continue;
                                if (!el.textContent || !el.textContent.includes(fname)) continue;
                                if (el.closest('div.message-out, div.message-in, footer, #pane-side')) continue;
                                const r = el.getBoundingClientRect();
                                if (r.width > 0 && r.height > 0) return true;
                            }
                            return false;
                        }""",
                        filename,
                    )
                    if found:
                        return True
                except Exception:
                    pass
            return False

        def _click_bottom_right_send(wait_seconds: float = 10.0) -> bool:
            """Find the bottom-rightmost visible Send button and click it with a real mouse event."""
            sels = [
                # Preview overlay Send buttons (WhatsApp Web media/document preview) â€” try these first
                'div[role="dialog"] button[aria-label="Send"]',
                'div[role="dialog"] div[role="button"][aria-label="Send"]',
                'div[role="dialog"] span[data-icon="wds-ic-send-filled"]',
                'div[role="dialog"] span[data-icon="send"]',
                # Regular footer Send buttons (fallback)
                'div[role="button"][aria-label="Send"]',
                'button[aria-label="Send"]',
                '[aria-label="Send"]',
                '[data-testid="compose-btn-send"]',
                'span[data-icon="wds-ic-send-filled"]',
                'span[data-icon="send"]',
            ]
            deadline = time.monotonic() + max(2.0, wait_seconds)
            while time.monotonic() < deadline:
                best = None
                best_score = -1.0
                for sel in sels:
                    loc = page.locator(sel)
                    try:
                        count = loc.count()
                    except Exception:
                        continue
                    for i in range(count):
                        el = loc.nth(i)
                        try:
                            if not el.is_visible():
                                continue
                            box = el.bounding_box()
                            if not box or box["width"] < 14 or box["height"] < 14:
                                continue
                            # Bottom-rightmost visible Send button wins (preview overlay green button)
                            score = box["x"] + box["y"] * 1.5
                            if score > best_score:
                                best_score = score
                                best = (el, box)
                        except Exception:
                            continue
                if best is not None:
                    el, box = best
                    cx = box["x"] + box["width"] / 2.0
                    cy = box["y"] + box["height"] / 2.0
                    # Try coordinate mouse click first (penetrates overlay wrappers & triggers React)
                    for attempt in range(3):
                        try:
                            page.mouse.move(cx, cy)
                            time.sleep(0.1)
                            page.mouse.click(cx, cy)
                            time.sleep(0.3)
                            return True
                        except Exception:
                            pass
                        try:
                            el.click(force=True, timeout=1000)
                            time.sleep(0.3)
                            return True
                        except Exception:
                            pass
                    # Final fallback: direct DOM click on button/role=button ancestor
                    try:
                        el.evaluate(
                            "n => { const target = n.closest('button,[role=\"button\"]') || n; target.click(); }"
                        )
                        time.sleep(0.3)
                        return True
                    except Exception:
                        pass
                time.sleep(0.35)
            return False

        def _safe_click_send(prefer_last: bool = True, wait_seconds: float = 12.0, min_index: int = 0) -> bool:
            """Click the topmost visible WhatsApp Web Send button without overlay interception."""
            selectors = [
                'button[aria-label="Send"]',
                'div[role="button"][aria-label="Send"]',
                '[aria-label="Send"]',
                '[data-testid="compose-btn-send"]',
                'span[data-icon="wds-ic-send-filled"]',
                'span[data-icon="send"]',
            ]
            deadline = time.monotonic() + max(2.0, wait_seconds)
            while time.monotonic() < deadline:
                for sel in selectors:
                    loc = page.locator(sel)
                    try:
                        count = loc.count()
                    except Exception:
                        continue
                    if count == 0:
                        continue
                    indices = range(count - 1, min_index - 1, -1) if prefer_last else range(min_index, count)
                    for i in indices:
                        if i < 0 or i >= count:
                            continue
                        el = loc.nth(i)
                        try:
                            if not el.is_visible():
                                continue
                            box = el.bounding_box()
                            if not box or box["width"] < 8 or box["height"] < 8:
                                continue
                            # 1. Try normal click first
                            try:
                                el.click(timeout=2000)
                                return True
                            except Exception:
                                pass
                            # 2. Try force click (handles <span aria-hidden> / overlay wrappers)
                            try:
                                el.click(force=True, timeout=2000)
                                return True
                            except Exception:
                                pass
                            # 3. Final fallback: direct DOM click on button/role=button ancestor
                            try:
                                el.evaluate(
                                    "node => { const target = node.closest('button, [role=\"button\"]') || node; target.click(); }"
                                )
                                return True
                            except Exception:
                                pass
                        except Exception:
                            continue
                time.sleep(0.4)
            return False

        def _dismiss_overlays() -> None:
            """Close any leftover PDF viewer, media modal, or Attach menu before a new send."""
            try:
                page.keyboard.press("Escape")
                time.sleep(0.25)
                page.keyboard.press("Escape")
                time.sleep(0.25)
            except Exception:
                pass

        def do_send_message(recipient: str, body: str) -> dict[str, Any]:
            nonlocal page
            if page is None or page.is_closed():
                return {
                    "ok": False,
                    "error_code": "browser_closed",
                    "error": "WhatsApp Web browser window is closed.",
                }
            timeout_ms = int(float(self._get_setting("wa_send_timeout_seconds", "35") or 35) * 1000)
            encoded_text = urllib.parse.quote(body, safe="")
            url = f"https://web.whatsapp.com/send?phone={recipient}&text={encoded_text}"
            try:
                _dismiss_overlays()
                page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                deadline = time.monotonic() + (timeout_ms / 1000.0)
                composer_selectors = [
                    'footer div[contenteditable="true"]',
                    'div[contenteditable="true"][data-tab="10"]',
                ]
                invalid_selectors = [
                    'div:has-text("Phone number shared via url is invalid")',
                    'div:has-text("isn\'t on WhatsApp")',
                ]

                # 1. Wait until the chat composer is genuinely mounted and ready
                composer_ready = False
                while time.monotonic() < deadline:
                    for inv in invalid_selectors:
                        loc = page.locator(inv)
                        if loc.count() > 0 and loc.first.is_visible():
                            try:
                                page.locator('button:has-text("OK")').first.click(timeout=1500)
                            except Exception:
                                pass
                            return {
                                "ok": False,
                                "error_code": "invalid_recipient",
                                "error": f"Phone number +{recipient} is not registered on WhatsApp or is invalid.",
                            }
                    for sel in composer_selectors:
                        comp = page.locator(sel)
                        if comp.count() > 0 and comp.first.is_visible():
                            composer_ready = True
                            break
                    if composer_ready:
                        break
                    time.sleep(0.5)

                if not composer_ready:
                    return {
                        "ok": False,
                        "error_code": "send_timeout",
                        "error": (
                            "Timed out waiting for WhatsApp Web chat composer. "
                            "Verify the session is still logged in and the recipient number is valid."
                        ),
                    }

                # Give WA Web a moment to populate ?text= into the composer
                time.sleep(0.8)
                if not _composer_text():
                    # If ?text= didn't populate, explicitly insert text into composer
                    for sel in composer_selectors:
                        comp = page.locator(sel)
                        if comp.count() > 0 and comp.first.is_visible():
                            comp.first.click(force=True, timeout=2000)
                            page.keyboard.insert_text(body)
                            time.sleep(0.4)
                            break

                before_out = _count_outgoing_messages()

                # 2. Click Send (or Enter fallback)
                clicked = _safe_click_send(prefer_last=True, wait_seconds=4.0)
                if not clicked:
                    for sel in composer_selectors:
                        comp = page.locator(sel)
                        if comp.count() > 0 and comp.first.is_visible():
                            comp.first.focus()
                            page.keyboard.press("Enter")
                            break

                # 3. Verify the message actually left the composer / appeared in chat
                verify_deadline = time.monotonic() + 8.0
                verified = False
                while time.monotonic() < verify_deadline:
                    if _count_outgoing_messages() > before_out or not _composer_text():
                        verified = True
                        break
                    time.sleep(0.4)

                if not verified:
                    # One retry with Enter
                    for sel in composer_selectors:
                        comp = page.locator(sel)
                        if comp.count() > 0 and comp.first.is_visible():
                            comp.first.focus()
                            page.keyboard.press("Enter")
                            break
                    retry_deadline = time.monotonic() + 5.0
                    while time.monotonic() < retry_deadline:
                        if _count_outgoing_messages() > before_out or not _composer_text():
                            verified = True
                            break
                        time.sleep(0.4)

                if not verified:
                    return {
                        "ok": False,
                        "error_code": "send_unconfirmed",
                        "error": "Message remained in WhatsApp composer and could not be confirmed as sent.",
                    }

                time.sleep(1.5)
                sent_at = _utc_now()
                self._add_event("success", f"Real message sent and confirmed via WhatsApp Web to +{recipient}.")
                return {"ok": True, "sent_at": sent_at}
            except Exception as exc:
                return {
                    "ok": False,
                    "error_code": "send_exception",
                    "error": f"WhatsApp Web send error: {exc}",
                }

        def _check_last_outgoing_delivery_tick() -> bool:
            """Check if the newest outgoing message bubble exposes a sent/delivered tick."""
            try:
                return bool(
                    page.evaluate(
                        """() => {
                            const outs = document.querySelectorAll('div.message-out, [data-id^="true_"]');
                            if (!outs.length) return false;
                            const last = outs[outs.length - 1];
                            return !!(
                                last.querySelector('span[data-icon="msg-check"]') ||
                                last.querySelector('span[data-icon="msg-dblcheck"]') ||
                                last.querySelector('[aria-label*="Sent" i]') ||
                                last.querySelector('[aria-label*="Delivered" i]') ||
                                last.querySelector('[aria-label*="Read" i]')
                            );
                        }"""
                    )
                )
            except Exception:
                return False

        def do_send_document(
            recipient: str,
            file_path: str,
            caption: str,
            filename: str,
            media_kind: str = "document",
        ) -> dict[str, Any]:
            nonlocal page
            states: dict[str, bool] = {
                "file_selected": True,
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
                    "states": states,
                }
            if not os.path.isfile(file_path) or os.path.getsize(file_path) <= 0:
                return {
                    "ok": False,
                    "status": "failed",
                    "error_code": "missing_file",
                    "error": f"Staged attachment '{filename}' is missing or empty on disk.",
                    "states": states,
                }

            timeout_ms = int(float(self._get_setting("wa_send_timeout_seconds", "35") or 35) * 1000)
            url = f"https://web.whatsapp.com/send?phone={recipient}"
            try:
                _dismiss_overlays()
                page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                deadline = time.monotonic() + (timeout_ms / 1000.0)
                attach_selectors = [
                    'button[title="Attach"]',
                    'button[aria-label="Attach"]',
                    'div[role="button"][aria-label="Attach"]',
                    'div[title="Attach"]',
                    '[aria-label="Attach"]',
                    '[data-testid="clip"]',
                    'span[data-icon="plus-rounded"]',
                    'span[data-icon="plus"]',
                    'span[data-icon="clip"]',
                ]
                invalid_selectors = [
                    'div:has-text("Phone number shared via url is invalid")',
                    'div:has-text("isn\'t on WhatsApp")',
                ]

                # 1. Wait for chat to open and click Attach
                opened_chat = False
                while time.monotonic() < deadline:
                    for inv in invalid_selectors:
                        loc = page.locator(inv)
                        if loc.count() > 0 and loc.first.is_visible():
                            try:
                                page.locator('button:has-text("OK")').first.click(timeout=1500)
                            except Exception:
                                pass
                            return {
                                "ok": False,
                                "status": "failed",
                                "error_code": "invalid_recipient",
                                "error": f"Phone number +{recipient} is not registered on WhatsApp or is invalid.",
                                "states": states,
                            }
                    for sel in attach_selectors:
                        btn = page.locator(sel)
                        if btn.count() > 0 and btn.first.is_visible():
                            try:
                                btn.first.click(timeout=4000)
                            except Exception:
                                btn.first.click(force=True, timeout=4000)
                            opened_chat = True
                            break
                    if opened_chat:
                        break
                    time.sleep(0.5)

                if not opened_chat:
                    return {
                        "ok": False,
                        "status": "failed",
                        "error_code": "chat_open_timeout",
                        "error": "Timed out opening WhatsApp chat to attach file.",
                        "states": states,
                    }

                time.sleep(0.6)
                before_out = _count_outgoing_messages()
                before_send_btns = _count_send_buttons()

                # 2. Attach file using media_kind-appropriate validated input / chooser
                attached = False
                attach_method = ""

                def _try_input_locator(loc_sel: str) -> bool:
                    loc = page.locator(loc_sel)
                    cnt = loc.count()
                    for idx in range(cnt):
                        inp = loc.nth(idx)
                        try:
                            inp.set_input_files(file_path, timeout=4000)
                            has_file = inp.evaluate("el => el.files && el.files.length > 0")
                            if has_file:
                                return True
                        except Exception:
                            continue
                    return False

                if media_kind == "image":
                    # Images: prefer Photos & Videos input/menu so WhatsApp sends as normal photo media
                    for isel in ('input[type="file"][accept*="image"]',):
                        if _try_input_locator(isel):
                            attached = True
                            attach_method = f"image_input:{isel}"
                            break
                    if not attached:
                        media_menu_selectors = [
                            '[data-testid="mi-attach-media"]',
                            'div[role="menuitem"][aria-label*="Photo" i]',
                            'li[data-animate-dropdown-item="true"]:has-text("Photos")',
                            'span[data-icon="image"]',
                        ]
                        for msel in media_menu_selectors:
                            mloc = page.locator(msel)
                            try:
                                if mloc.count() > 0 and mloc.first.is_visible():
                                    with page.expect_file_chooser(timeout=2500) as fc_info:
                                        mloc.first.click(force=True, timeout=1500)
                                    fc_info.value.set_files(file_path)
                                    attached = True
                                    attach_method = f"image_chooser:{msel}"
                                    break
                            except Exception:
                                continue
                else:
                    # Documents: prefer Document input/menu
                    for dsel in ('input[type="file"][accept="*"]',):
                        if _try_input_locator(dsel):
                            attached = True
                            attach_method = f"doc_input:{dsel}"
                            break
                    if not attached:
                        doc_menu_selectors = [
                            '[data-testid="mi-attach-document"]',
                            'div[role="menuitem"][aria-label*="Document" i]',
                            'li[data-animate-dropdown-item="true"]:has-text("Document")',
                            'span[data-icon="document"]',
                        ]
                        for dsel in doc_menu_selectors:
                            dloc = page.locator(dsel)
                            try:
                                if dloc.count() > 0 and dloc.first.is_visible():
                                    with page.expect_file_chooser(timeout=2500) as fc_info:
                                        dloc.first.click(force=True, timeout=1500)
                                    fc_info.value.set_files(file_path)
                                    attached = True
                                    attach_method = f"doc_chooser:{dsel}"
                                    break
                            except Exception:
                                continue

                # Validated fallback across any matching input[type="file"]
                if not attached:
                    all_inputs = page.locator('input[type="file"]')
                    for idx in range(all_inputs.count() - 1, -1, -1):
                        inp = all_inputs.nth(idx)
                        try:
                            acc = (inp.get_attribute("accept") or "").lower()
                            if media_kind == "image" and ("image" in acc or acc == "*" or not acc):
                                inp.set_input_files(file_path, timeout=4000)
                                if inp.evaluate("el => el.files && el.files.length > 0"):
                                    attached = True
                                    attach_method = f"fallback_img_input[{idx}] accept={acc}"
                                    break
                            elif media_kind != "image" and ("image/" not in acc or "*" in acc or "pdf" in acc or not acc):
                                inp.set_input_files(file_path, timeout=4000)
                                if inp.evaluate("el => el.files && el.files.length > 0"):
                                    attached = True
                                    attach_method = f"fallback_doc_input[{idx}] accept={acc}"
                                    break
                        except Exception:
                            continue

                if not attached:
                    shot = _save_diag_screenshot("last_doc_error.png")
                    return {
                        "ok": False,
                        "status": "failed",
                        "error_code": "attach_failed",
                        "error": f"Could not locate WhatsApp Web {media_kind} uploader after clicking Attach.{f' Screenshot: {shot}' if shot else ''}",
                        "states": states,
                    }

                states["file_attached"] = True
                self._add_event("info", f"{media_kind.title()} '{filename}' attached via {attach_method}. Waiting for preview...")

                # 3. Wait until the REAL preview overlay opens
                preview_deadline = time.monotonic() + 30.0
                while time.monotonic() < preview_deadline:
                    if _has_media_preview(filename) or _count_send_buttons() > before_send_btns:
                        states["preview_loaded"] = True
                        break
                    time.sleep(0.25)

                if not states["preview_loaded"]:
                    shot = _save_diag_screenshot("last_doc_error.png")
                    return {
                        "ok": False,
                        "status": "failed",
                        "error_code": "preview_timeout",
                        "error": (
                            "WhatsApp Web did not open the preview screen after attaching. "
                            f"The attachment was NOT sent.{f' Diagnostic screenshot: {shot}' if shot else ''}"
                        ),
                        "states": states,
                    }

                time.sleep(0.8)

                # 4. Optional caption inside preview overlay (never type into footer here)
                caption_typed = False
                if caption:
                    cap_candidates = [
                        'div[data-testid="media-caption-input-container"] div[contenteditable="true"]',
                        'div[contenteditable="true"][aria-label*="caption" i]',
                        'div[contenteditable="true"][aria-placeholder*="caption" i]',
                        'div[role="dialog"] div[contenteditable="true"]',
                    ]
                    for csel in cap_candidates:
                        cloc = page.locator(csel)
                        try:
                            count = cloc.count()
                        except Exception:
                            continue
                        if count == 0:
                            continue
                        cloc = cloc.last
                        try:
                            if not cloc.is_visible():
                                continue
                            if cloc.evaluate("el => !!el.closest('footer')"):
                                continue
                            cloc.click(force=True, timeout=1000)
                            page.keyboard.insert_text(caption)
                            caption_typed = True
                            time.sleep(0.4)
                            break
                        except Exception:
                            continue

                # 5. Controlled single Send click (NO unconditional Enter!)
                send_clicked = _click_bottom_right_send(wait_seconds=8.0)
                if not send_clicked:
                    send_clicked = _safe_click_send(prefer_last=True, wait_seconds=4.0, min_index=before_send_btns)

                if not send_clicked:
                    shot = _save_diag_screenshot("last_doc_error.png")
                    return {
                        "ok": False,
                        "status": "failed",
                        "error_code": "send_button_not_clicked",
                        "error": f"Could not click the WhatsApp preview Send button for '{filename}'.",
                        "diagnostic_screenshot": shot,
                        "states": states,
                    }

                states["send_attempted"] = True

                # 6. State-aware verification (closing preview alone NEVER means sent!)
                def _wait_for_outgoing_bubble(wait_sec: float) -> bool:
                    end = time.monotonic() + wait_sec
                    while time.monotonic() < end:
                        if _count_outgoing_messages() > before_out:
                            return True
                        if media_kind == "document" and filename:
                            try:
                                if page.locator(f'div.message-out:has-text("{filename}")').count() > 0:
                                    return True
                            except Exception:
                                pass
                        time.sleep(0.35)
                    return False

                # First wait up to 10s for bubble to appear
                if _wait_for_outgoing_bubble(10.0):
                    states["message_in_chat"] = True
                elif _has_media_preview(filename):
                    # Preview is STILL open and no bubble appeared: try ONE controlled fallback click
                    self._add_event("warning", f"Preview still open for '{filename}'. Performing single controlled Send retry...")
                    _safe_click_send(prefer_last=True, wait_seconds=4.0, min_index=before_send_btns)
                    if _wait_for_outgoing_bubble(15.0):
                        states["message_in_chat"] = True

                # If preview closed but bubble not yet counted, give a 6s settle window;
                # if STILL no outgoing bubble, report truthful sent_unconfirmed (NEVER sent!)
                if not states["message_in_chat"] and not _has_media_preview(filename):
                    if _wait_for_outgoing_bubble(6.0):
                        states["message_in_chat"] = True

                if not states["message_in_chat"]:
                    shot = _save_diag_screenshot("last_doc_error.png")
                    if not _has_media_preview(filename):
                        self._add_event(
                            "warning",
                            f"Preview closed for '{filename}' after Send, but outgoing chat bubble was not confirmed.",
                        )
                        return {
                            "ok": False,
                            "uncertain": True,
                            "status": "sent_unconfirmed",
                            "error_code": "sent_unconfirmed",
                            "error": (
                                f"Send was attempted for '{filename}' and the preview closed, "
                                "but WhatsApp Web did not confirm a new outgoing message bubble in chat. "
                                "Check the chat before retrying to avoid duplicates."
                            ),
                            "diagnostic_screenshot": shot,
                            "states": states,
                        }
                    return {
                        "ok": False,
                        "status": "failed",
                        "error_code": "document_not_sent",
                        "error": (
                            f"Attachment '{filename}' was NOT confirmed as a new outgoing WhatsApp message. "
                            f"{f'Diagnostic screenshot saved at {shot}' if shot else 'Open Preview Live WhatsApp to inspect.'}"
                        ),
                        "diagnostic_screenshot": shot,
                        "states": states,
                    }

                states["delivery_confirmed"] = _check_last_outgoing_delivery_tick()
                time.sleep(1.2)

                # If preview had no caption box, send caption cleanly as a follow-up message
                if caption and not caption_typed:
                    try:
                        comp = page.locator('footer div[contenteditable="true"]').first
                        if comp.count() > 0 and comp.is_visible():
                            comp.click(force=True, timeout=2000)
                            page.keyboard.insert_text(caption)
                            time.sleep(0.3)
                            page.keyboard.press("Enter")
                            time.sleep(1.0)
                            self._add_event("info", f"Sent companion message text after '{filename}'.")
                    except Exception:
                        pass

                sent_at = _utc_now()
                self._add_event(
                    "success",
                    f"Real {media_kind} '{filename}' sent and confirmed in chat to +{recipient}.",
                )
                return {
                    "ok": True,
                    "status": "sent",
                    "sent_at": sent_at,
                    "attach_method": attach_method,
                    "states": states,
                }
            except Exception as exc:
                return {
                    "ok": False,
                    "status": "failed",
                    "error_code": "document_send_exception",
                    "error": f"WhatsApp Web attachment send error: {exc}",
                    "states": states,
                }

        def do_heal() -> bool:
            """Self-heal: dismiss overlays, reload WhatsApp Web or relaunch browser from persisted session."""
            nonlocal page, context
            try:
                if context is None or page is None or page.is_closed():
                    self._add_event("info", "Auto-Solver: browser closed/crashed â€” relaunching from saved session...")
                    open_browser()
                    time.sleep(3.0)
                    inspect_page()
                    return True
                _dismiss_overlays()
                page.goto("https://web.whatsapp.com", wait_until="domcontentloaded", timeout=30000)
                deadline = time.monotonic() + 14.0
                while time.monotonic() < deadline:
                    try:
                        if page.locator("#pane-side").count() > 0 and page.locator("#pane-side").first.is_visible():
                            self._add_event("success", "Auto-Solver: WhatsApp Web session refreshed and ready.")
                            inspect_page()
                            return True
                    except Exception:
                        pass
                    time.sleep(0.5)
                inspect_page()
                return True
            except Exception as exc:
                self._add_event("warning", f"Auto-Solver reload failed ({exc}); restarting browser context...")
                try:
                    open_browser()
                    time.sleep(3.0)
                    inspect_page()
                    return True
                except Exception as exc2:
                    self._add_event("error", f"Auto-Solver could not recover browser: {exc2}")
                    return False

        def do_screenshot() -> bytes | None:
            nonlocal page
            if page is None or page.is_closed():
                return None
            return page.screenshot(type="png", full_page=False, timeout=8000)

        def do_pairing_code(phone_digits: str) -> dict[str, Any]:
            nonlocal page
            if page is None or page.is_closed():
                return {"ok": False, "error": "browser_closed", "message": "Browser is not open yet. Click Connect WhatsApp first."}
            try:
                # 1. Click "Log in with phone number" / "Link with phone number"
                link_selectors = [
                    'button:has-text("Log in with phone number")',
                    'div[role="button"]:has-text("Log in with phone number")',
                    'span:has-text("Log in with phone number")',
                    'button:has-text("Link with phone number")',
                    'div[role="button"]:has-text("Link with phone number")',
                    'span:has-text("Link with phone number")',
                ]
                clicked_link = False
                deadline = time.monotonic() + 12.0
                while time.monotonic() < deadline and not clicked_link:
                    for sel in link_selectors:
                        loc = page.locator(sel)
                        try:
                            if loc.count() > 0 and loc.first.is_visible():
                                loc.first.click(force=True, timeout=2000)
                                clicked_link = True
                                break
                        except Exception:
                            continue
                    if not clicked_link:
                        time.sleep(0.25)

                if not clicked_link:
                    return {
                        "ok": False,
                        "error": "pairing_option_not_found",
                        "message": "Could not find 'Link with phone number' on WhatsApp Web. Ensure QR login screen is loaded.",
                    }

                time.sleep(1.0)
                # 2. Fill phone number input (international digits with country code)
                phone_input = page.locator('input[type="text"], input[type="tel"], input[aria-label*="phone" i]').first
                phone_input.click(force=True, timeout=4000)
                page.keyboard.press("Control+A")
                page.keyboard.press("Backspace")
                phone_input.fill(f"+{phone_digits}")
                time.sleep(0.4)

                # 3. Click Next
                next_btn = page.locator('button:has-text("Next"), div[role="button"]:has-text("Next")').first
                next_btn.click(force=True, timeout=4000)

                # 4. Read the 8-character pairing code (e.g. ABCD-EFGH)
                import re as _re
                code_deadline = time.monotonic() + 15.0
                while time.monotonic() < code_deadline:
                    # WhatsApp renders code inside data-link-code or 8 individual aria-label cells
                    code_el = page.locator('[data-link-code]')
                    if code_el.count() > 0:
                        raw_code = (code_el.first.get_attribute("data-link-code") or "").strip()
                        if raw_code:
                            self._set_state(pairing_code=raw_code, pairing_phone=f"+{phone_digits}", session_status="pending_qr")
                            self._add_event("info", f"Live WhatsApp pairing code generated for +{phone_digits}.")
                            return {"ok": True, "pairing_code": raw_code, "phone": f"+{phone_digits}"}
                    body_txt = page.locator("body").inner_text(timeout=2000) or ""
                    m = _re.search(r"\b([A-Z0-9]{4}-[A-Z0-9]{4})\b", body_txt)
                    if m:
                        raw_code = m.group(1)
                        self._set_state(pairing_code=raw_code, pairing_phone=f"+{phone_digits}", session_status="pending_qr")
                        self._add_event("info", f"Live WhatsApp pairing code generated for +{phone_digits}.")
                        return {"ok": True, "pairing_code": raw_code, "phone": f"+{phone_digits}"}
                    time.sleep(0.6)

                return {"ok": False, "error": "pairing_code_timeout", "message": "Timed out waiting for WhatsApp Web to display the pairing code."}
            except Exception as exc:
                return {"ok": False, "error": "pairing_exception", "message": f"Pairing code error: {exc}"}

        while not self._stop_event.is_set():
            try:
                cmd = self._cmd_queue.get(timeout=0.5)
            except queue.Empty:
                cmd = None

            if cmd is not None:
                try:
                    if cmd.action == "connect":
                        open_browser()
                        cmd.result = True
                    elif cmd.action == "heal":
                        cmd.result = do_heal()
                    elif cmd.action == "screenshot":
                        cmd.result = do_screenshot()
                    elif cmd.action == "pairing_code":
                        cmd.result = do_pairing_code(cmd.payload["phone"])
                    elif cmd.action == "disconnect":
                        close_browser()
                        cmd.result = True
                        cmd.event.set()
                        return
                    elif cmd.action == "send_message":
                        cmd.result = do_send_message(
                            cmd.payload["recipient"],
                            cmd.payload["message"],
                        )
                        last_poll = time.monotonic()
                        lost_connected_ticks = 0
                    elif cmd.action == "send_document":
                        cmd.result = do_send_document(
                            cmd.payload["recipient"],
                            cmd.payload["file_path"],
                            cmd.payload["caption"],
                            cmd.payload["filename"],
                            cmd.payload.get("media_kind", "document"),
                        )
                        last_poll = time.monotonic()
                        lost_connected_ticks = 0
                    else:
                        cmd.error = f"Unknown action: {cmd.action}"
                except Exception as exc:
                    cmd.error = str(exc)
                    self._set_state(
                        connection_status="error",
                        session_status="error",
                        reconnection_status="failed",
                        last_error=str(exc),
                    )
                    self._add_event("error", f"Worker error ({cmd.action}): {exc}")
                finally:
                    cmd.event.set()

            # Auto-reconnect watchdog: never stay disconnected unless user explicitly clicked Disconnect
            now = time.monotonic()
            if self._desired_connected and (context is None or page is None or page.is_closed()):
                if now >= self._next_reconnect_at:
                    self._reconnect_attempts += 1
                    delay = min(30.0, 5.0 * (2 ** min(self._reconnect_attempts - 1, 3)))
                    self._next_reconnect_at = now + delay
                    self._set_state(
                        connection_status="reconnecting",
                        session_status="pending_qr",
                        reconnection_status="attempting",
                    )
                    self._add_event(
                        "warning",
                        f"WhatsApp session interrupted. Auto-reconnecting (attempt #{self._reconnect_attempts})...",
                    )
                    try:
                        open_browser()
                        self._reconnect_attempts = 0
                    except Exception as exc:
                        self._set_state(
                            connection_status="reconnecting",
                            session_status="error",
                            reconnection_status="attempting",
                            last_error=f"Reconnect attempt failed: {exc}. Retrying in {int(delay)}s...",
                        )
                        self._add_event("error", f"Auto-reconnect failed: {exc}. Retrying in {int(delay)}s.")

            # Adaptive poll interval: fast (1.0s) when waiting for QR/login, relaxed (4.0s) when connected
            with self._lock:
                _st = self._state["connection_status"]
            poll_interval = 1.0 if _st in ("launching", "qr_ready", "authenticating", "reconnecting") else 4.0
            if context is not None and page is not None and not page.is_closed() and (now - last_poll) >= poll_interval:
                last_poll = now
                inspect_page()

        close_browser()
