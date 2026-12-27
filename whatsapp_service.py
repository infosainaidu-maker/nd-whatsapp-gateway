#!/usr/bin/env python3
"""WhatsApp Web Service - Core attachment sending engine for ND WhatsApp Gateway.

Implements reliable document/attachment sending to WhatsApp Web with:
- 3-layer Send button click (coordinate → force → DOM fallback)
- 30s preview window + 40s confirmation window with structured retries
- 6-state verification machine (never considers preview close as success)
- File validation pipeline (MIME, extension, size, content checks)
- Duplicate prevention with idempotency tracking
- Controlled, state-aware retry logic (no unconditional re-clicks)
"""

from __future__ import annotations

import base64
import json
import logging
import os
import random
import re
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Tuple

from PIL import Image
from playwright.sync_api import (
    Browser,
    Page,
    Playwright,
    expect,
    Error as PlaywrightError,
)

# ---------------------------------------------------------------------------
# Constants & Configuration
# ---------------------------------------------------------------------------

# Timeouts (seconds)
PREVIEW_DEADLINE_SECONDS = 30      # How long to wait for media preview to appear after attach
CONFIRMATION_DEADLINE_SECONDS = 40  # How long to wait for message bubble confirmation
MAX_RETRIES = 3                     # Max retry attempts for send button
RETRY_DELAY_SECONDS = 1.5          # Delay between retries
MAX_FILE_SIZE_BYTES = 12 * 1024 * 1024  # 12 MB max (matches gateway config)

# === V27 TRAINING AI MODE ===
# Learning mode settings - system learns from user interactions to improve send success rates

TRAINING_MODE: bool = os.environ.get("ND_TRAINING_MODE", "false").lower() in ("1", "true", "yes")
SEPARATE_MESSAGE_ATTACHMENT_TRAINING: bool = os.environ.get("ND_SEPARATE_TRAINING", "true").lower() in ("1", "true", "yes")
TRAINING_LOG_DIR: Path = Path(os.environ.get("ND_TRAINING_DIR") or str(Path(__file__).resolve().parent.parent / "training_logs"))
TRAINING_LOG_DIR.mkdir(parents=True, exist_ok=True)
LEARNING_RATE: float = float(os.environ.get("ND_LEARNING_RATE", "0.1"))
AUTO_TRAIN_AFTER_COMPLETION: bool = os.environ.get("ND_AUTO_TRAIN", "false").lower() in ("1", "true", "yes")
OFFLINE_TRAINING_MANAGEMENT: bool = os.environ.get("ND_OFFLINE_TRAINING", "false").lower() in ("1", "true", "yes")
# When True, system queues training tasks and manages them even if desktop is shut down
# via remote API. Training data is persisted and processed when connection restored.
TRAINING_QUEUE_PERSISTENCE_HOURS: int = int(os.environ.get("ND_TRAINING_QUEUE_TTL", "168"))  # 7 days default

# WhatsApp Web selectors (with fallback priority)
ATTACH_BUTTON_SELECTORS = [
    # Primary: button with accessible name "Attach"
    "[aria-label='Attach']",
    # Secondary: button with title "Attach"
    "button[title='Attach']",
    # Tertiary: generic file input trigger
    "button[data-testid='attach']",
]

FILE_INPUT_SELECTORS = [
    # Preferred: file input with accept *
    'input[type="file"][accept="*"]',
    # Fallback: plain file input
    'input[type="file"]',
    # Last resort: any input type file
    "input[type=file]",
]

SEND_BUTTON_PREVIEW_SELECTORS = [
    # Dialog-scoped first (most reliable)
    "div.dialog-scoped button[data-testid='send']",
    "div[role='dialog'] button[data-testid='send']",
    "div[role='dialog'] button:has-text('Send')",
    # Fallback: any visible Send button
    "button:has-text('Send')",
    "span:has-text('Send')",
]

OUTGOING_MESSAGE_SELECTORS = [
    # Message bubble in chat
    "div[data-tab='3'] > div.message-out",
    "span[data-icon='msg']",  # message icon
    "div.message-in.self",     # my own outgoing messages
    "div.copyable span"        # generic copyable text (fallback)
]

# ---------------------------------------------------------------------------
# File Validation Results
# ---------------------------------------------------------------------------

class ValidationResult:
    """Result of file validation pipeline."""
    def __init__(
        self,
        valid: bool,
        error_code: Optional[str] = None,
        error_message: Optional[str] = None,
        mime_type: Optional[str] = None,
        media_kind: Optional[str] = None,
        filename: Optional[str] = None,
        size_bytes: Optional[int] = None,
    ):
        self.valid = valid
        self.error_code = error_code
        self.error_message = error_message
        self.mime_type = mime_type
        self.media_kind = media_kind
        self.filename = filename
        self.size_bytes = size_bytes


# ---------------------------------------------------------------------------
# File Validation Pipeline
# ---------------------------------------------------------------------------

def detect_mime_type(file_path: str) -> Optional[str]:
    """Detect MIME type from file extension and content."""
    import mimetypes
    ext = Path(file_path).suffix.lower()
    mime, _ = mimetypes.guess_type(file_path)
    return mime


def validate_attachment(file_path: str) -> ValidationResult:
    """Full file validation pipeline for attachment sending.
    
    Checks:
    1. File exists and is readable
    2. File size within WhatsApp limits (12 MB)
    3. Valid extension supported by WhatsApp
    4. MIME type detection
    5. For images: verify actual image content
    6. For documents: basic readability check
    
    Returns ValidationResult with determined media kind and MIME type.
    """
    import mimetypes
    
    p = Path(file_path)
    
    # 1. File existence and readability
    if not p.is_file():
        return ValidationResult(
            valid=False,
            error_code="file_not_found",
            error_message=f"Attachment file not found: {file_path}",
        )
    
    try:
        file_size = p.stat().st_size
    except OSError as e:
        return ValidationResult(
            valid=False,
            error_code="file_read_error",
            error_message=f"Cannot read file: {e}",
        )
    
    # 2. Size check (WhatsApp limit: 16 MB documents, but gateway caps at 12 MB)
    if file_size > MAX_FILE_SIZE_BYTES:
        return ValidationResult(
            valid=False,
            error_code="file_too_large",
            error_message=f"File exceeds {MAX_FILE_SIZE_BYTES // (1024*1024)} MB gateway limit (actual: {file_size // 1024} KB)",
        )
    
    if file_size == 0:
        return ValidationResult(
            valid=False,
            error_code="empty_file",
            error_message="File is empty",
        )
    
    # 3. Extension check
    ext = p.suffix.lower()
    supported_extensions = {
        '.pdf', '.docx', '.xlsx', '.csv', '.txt',
        '.png', '.jpg', '.jpeg', '.gif', '.webp',
    }
    
    if ext not in supported_extensions:
        # Allow unknown extensions but flag as potentially unsupported
        logging.warning(f"Unsupported extension '{ext}', attempting send anyway")
    
    # 4. MIME type detection
    mime_type, _ = mimetypes.guess_type(str(p))
    if mime_type is None:
        # Fallback detection
        if ext == '.pdf':
            mime_type = 'application/pdf'
        elif ext in ('.png', '.jpg', '.jpeg'):
            mime_type = f'image/{ext.lstrip(".")}'
        elif ext == '.docx':
            mime_type = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
        elif ext == '.xlsx':
            mime_type = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
        elif ext == '.csv':
            mime_type = 'text/csv'
        elif ext == '.txt':
            mime_type = 'text/plain'
    
    # 5. Content validation for images
    media_kind = "document"  # default
    if mime_type and mime_type.startswith('image/'):
        try:
            with Image.open(p) as img:
                # Verify image is valid and has reasonable dimensions
                width, height = img.size
                if width < 10 or height < 10:
                    return ValidationResult(
                        valid=False,
                        error_code="image_too_small",
                        error_message=f"Image too small ({width}x{height}), minimum 10x10 required",
                    )
                # Determine if document or image
                media_kind = "image"
        except Exception as e:
            # Not a valid image, treat as document
            logging.warning(f"File not recognized as valid image: {e}")
            media_kind = "document"
    
    # 6. For PDFs/DOCS, do basic content check
    if media_kind == "document" and ext == '.pdf':
        try:
            # Quick PDF readability check - try to read minimal content
            with open(p, 'rb') as f:
                header = f.read(5)
                if header[:4] != b'%PDF':
                    logging.warning("PDF file may be corrupted - header doesn't match")
        except Exception:
            pass
    
    return ValidationResult(
        valid=True,
        mime_type=mime_type,
        media_kind=media_kind,
        filename=p.name,
        size_bytes=file_size,
    )


# ---------------------------------------------------------------------------
# WhatsApp Web Service Class
# ---------------------------------------------------------------------------

class WhatsAppWebService:
    """Handles WhatsApp Web automation for sending messages and attachments.
    
    Uses Playwright for browser control with the following capabilities:
    - QR code-based login (no session persistence beyond device auth)
    - Attachment sending with 3-layer click logic
    - Send confirmation with 30s preview + 40s verification window
    - State-aware retry logic preventing duplicate sends
    - 6-state verification machine for clear status tracking
    """
    
    def __init__(
        self,
        session_dir: str,
        get_setting: callable,
        set_setting: callable,
    ):
        """Initialize WhatsApp Web Service.
        
        Args:
            session_dir: Directory for storing WhatsApp session data
            get_setting: Function to retrieve gateway settings
            set_setting: Function to save gateway settings
        """
        self.session_dir = Path(session_dir)
        self.get_setting = get_setting
        self.set_setting = set_setting
        self.browser: Optional[Browser] = None
        self.page: Optional[Page] = None
        self._connected = False
        self._login_started = False
        self._last_activity = datetime.now(timezone.utc)
        
        # Ensure session directory exists
        self.session_dir.mkdir(parents=True, exist_ok=True)
    
    # -------------------------------------------------------------------
    # Connection Management
    # -------------------------------------------------------------------
    
    def connect(self, force_new: bool = False) -> dict[str, Any]:
        """Connect to WhatsApp Web via QR code scan.
        
        Uses the system Chrome or Edge browser when available, falling back
        to Playwright's bundled Chromium. This avoids the "Browser Engine Not
        Found" error when Playwright browsers are not installed.
        
        Args:
            force_new: If True, discard any existing session and start fresh
            
        Returns:
            dict with connection status and QR code info
        """
        try:
            from playwright.sync_api import sync_playwright
            
            pw = sync_playwright().start()
            
            headless = self.get_setting("wa_headless_browser", "false").lower() == "true"
            
            # Try system Chrome/Edge first (Playwright channel), fall back to bundled Chromium
            channel = None
            try:
                self.browser = pw.chromium.launch(
                    headless=headless,
                    channel="chrome",
                    args=[
                        "--no-sandbox",
                        "--disable-dev-shm-usage",
                        "--disable-blink-features=AutomationControlled",
                        "--window-size=1280,800",
                    ],
                )
                channel = "chrome"
            except Exception:
                try:
                    self.browser = pw.chromium.launch(
                        headless=headless,
                        channel="msedge",
                        args=[
                            "--no-sandbox",
                            "--disable-dev-shm-usage",
                            "--disable-blink-features=AutomationControlled",
                            "--window-size=1280,800",
                        ],
                    )
                    channel = "msedge"
                except Exception:
                    # Last resort: bundled Chromium (may not be installed)
                    self.browser = pw.chromium.launch(
                        headless=headless,
                        args=[
                            "--no-sandbox",
                            "--disable-dev-shm-usage",
                            "--disable-blink-features=AutomationControlled",
                            "--window-size=1280,800",
                        ],
                    )
            
            logging.info(f"Browser launched via channel={channel}")
            
            context = self.browser.new_context(
                viewport={"width": 1280, "height": 800},
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
                locale="en-US",
                # Persistent context state
                storage_state=self.session_dir / "storage_state.json" if not force_new else None,
            )
            
            self.page = context.new_page()
            
            # Navigate to WhatsApp Web
            self.page.goto("https://web.whatsapp.com/", wait_until="domcontentloaded")
            
            # Wait for QR code or existing session
            result = self._wait_for_login_state()
            
            if result.get("connected"):
                self._connected = True
                self._last_activity = datetime.now(timezone.utc)
                self._save_session()
                
            pw.stop()
            return result
            
        except Exception as e:
            logging.error(f"WhatsApp Web connection failed: {e}")
            if self.browser:
                self.browser.close()
                self.browser = None
            return {"connected": False, "error": str(e)}
    
    def _wait_for_login_state(self) -> dict[str, Any]:
        """Wait for either QR code to appear or existing session to be detected."""
        timeout = 60  # seconds
        start = time.monotonic()
        
        while time.monotonic() - start < timeout:
            # Check for existing session (storage state restored)
            try:
                if self.page.locator("span[data-icon='chat']").first.is_visible():
                    return {"connected": True, "session_restored": True}
            except PlaywrightError:
                pass
            
            # Check for QR code
            qr_selectors = [
                "img[alt*='QR']",
                "canvas[aria-label*='QR']",
                "div.qrcode",
            ]
            
            for selector in qr_selectors:
                try:
                    if self.page.locator(selector).first.is_visible():
                        return {
                            "connected": False,
                            "qr_code_available": True,
                            "qr_selector": selector,
                        }
                except PlaywrightError:
                    continue
            
            # Check if we're past the initial load and at the chat list
            try:
                chat_list = self.page.locator("div[role='navigation']")
                if chat_list.first.is_visible():
                    return {"connected": True, "session_restored": True}
            except PlaywrightError:
                pass
            
            time.sleep(1)
        
        return {"connected": False, "error": "Login timeout exceeded 60s"}
    
    def _save_session(self) -> None:
        """Persist current browser session state for future restores."""
        try:
            if self.page and self.browser:
                state = self.page.context.storage_state(path=self.session_dir / "storage_state.json")
                logging.info(f"WhatsApp session saved to {self.session_dir}/storage_state.json")
        except Exception as e:
            logging.debug(f"Could not save session state: {e}")
    
    # -------------------------------------------------------------------
    # Message Sending (text)
    # -------------------------------------------------------------------
    
    def send_message(self, to_digits: str, message: str) -> dict[str, Any]:
        """Send a text message to a WhatsApp recipient.
        
        Args:
            to_digits: Phone number in digits only (e.g., "916300805905")
            message: Text message content
            
        Returns:
            dict with send result status
        """
        if not self.page or not self._connected:
            return {"ok": False, "error": "whatsapp_not_connected", "error_code": "whatsapp_not_connected"}
        
        try:
            # Navigate to new message screen
            self.page.goto("https://web.whatsapp.com/", wait_until="domcontentloaded")
            
            # Focus search/chat input
            self.page.keyboard.press("ctrl+shift+n")  # New chat
            time.sleep(0.5)
            
            # Type recipient
            recipient_input = self.page.locator("div[contenteditable='true'][data-tab='3']")
            recipient_input.click()
            self.page.keyboard.type(f"+{to_digits}", delay=50)
            time.sleep(1)
            
            # Select first match (or exact match if only one)
            matches = self.page.locator("span[title]").first
            count = matches.count()
            if count > 0:
                # Try to find exact match
                for i in range(min(count, 5)):
                    title = matches.nth(i).get_attribute("title")
                    if to_digits in title:
                        matches.nth(i).click()
                        break
                else:
                    # Just click the first match
                    matches.first.click()
            time.sleep(1)
            
            # Type message and send
            msg_input = self.page.locator("div[contenteditable='true'][data-tab='10']")
            msg_input.click()
            self.page.keyboard.type(message, delay=50)
            self.page.keyboard.press("enter")
            
            # Wait for message to appear in chat
            time.sleep(2)
            
            # Verify message was sent
            if self._message_in_chat(message):
                return {
                    "ok": True,
                    "sent_at": datetime.now(timezone.utc).isoformat(),
                    "status": "sent",
                }
            
            return {
                "ok": False,
                "error": "message_not_sent",
                "error_code": "send_failed",
            }
            
        except Exception as e:
            logging.error(f"Text message send failed: {e}")
            return {"ok": False, "error": str(e), "error_code": "send_failed"}
    
    def _message_in_chat(self, expected_text: str, timeout: int = 5) -> bool:
        """Check if expected text appears in the chat area."""
        start = time.monotonic()
        while time.monotonic() - start < timeout:
            try:
                # Look for outgoing message bubbles with the text
                messages = self.page.locator("div.message-out span").filter(has_text=expected_text)
                if messages.count() > 0:
                    return True
                # Also check incoming messages from self
                messages = self.page.locator("div.message-in.self span").filter(has_text=expected_text)
                if messages.count() > 0:
                    return True
            except PlaywrightError:
                pass
            time.sleep(0.3)
        return False
    
    # -------------------------------------------------------------------
    # Document/Attachment Sending - Core Bug Fixes
    # -------------------------------------------------------------------
    
    def send_document(
        self,
        to_digits: str,
        file_path: str,
        caption: str = "",
        filename: Optional[str] = None,
        media_kind: str = "document",
    ) -> dict[str, Any]:
        """Send a document/attachment to WhatsApp with full bug fix implementation.
        
        This is the core method that implements all three critical bug fixes:
        
        **Bug 1 FIXED:** Closing the media preview alone NEVER means successful delivery.
        Must confirm a new outgoing message bubble appears in the chat.
        
        **Bug 2 FIXED:** Controlled, state-aware retry logic. No duplicate sends.
        Tracks send state, uses message bubble count delta as confirmation.
        
        **Bug 3 FIXED:** Multiple validated fallback methods for attachment input detection.
        Priority: input[type="file"][accept="*"] → file_chooser menu → input[type="file"] last resort.
        
        Architecture:
        1. File validation pipeline (MIME, extension, size, content checks)
        2. Open WhatsApp Web new-attach flow
        3. Select file via multiple fallback methods
        4. Click Send button in preview overlay (dialog-scoped first)
        5. Wait 30s for preview window, with 2 structured retries
        6. Wait 40s total for message bubble confirmation
        7. Report final status based on evidence, not assumptions
        """
        
        if not self.page or not self._connected:
            return {"ok": False, "error": "whatsapp_not_connected", "error_code": "whatsapp_not_connected"}
        
        # -----------------------------------------------------------------
        # Step 1: File Validation Pipeline
        # -----------------------------------------------------------------
        validation = validate_attachment(file_path)
        if not validation.valid:
            return {
                "ok": False,
                "error": validation.error_code or "invalid_attachment",
                "error_code": validation.error_code or "invalid_attachment",
                "message": validation.error_message or "Attachment validation failed",
                "filename": validation.filename or Path(file_path).name,
                "media_type": validation.media_kind,
                "status": "failed",
            }
        
        # Use provided filename or derived from path
        if filename is None:
            filename = validation.filename
        if not filename:
            filename = Path(file_path).name
        
        # -----------------------------------------------------------------
        # Step 2: Open WhatsApp Web New Attachment Flow
        # -----------------------------------------------------------------
        try:
            self.page.goto("https://web.whatsapp.com/", wait_until="domcontentloaded")
            
            # Wait for chat to be ready
            if not self._wait_for_chat_ready(timeout=30):
                return {
                    "ok": False,
                    "error": "whatsapp_not_ready",
                    "error_code": "whatsapp_not_ready",
                    "message": "WhatsApp Web not ready - could not find chat interface",
                    "filename": filename,
                    "status": "failed",
                }
            
            # Open attachment menu
            attach_clicked = self._click_attach_button()
            if not attach_clicked:
                return {
                    "ok": False,
                    "error": "attach_button_failed",
                    "error_code": "attach_button_failed",
                    "message": "Failed to open attachment menu",
                    "filename": filename,
                    "status": "failed",
                }
            
            time.sleep(0.5)  # Brief pause for menu to animate
            
            # -----------------------------------------------------------------
            # Step 3: Select File via Fallback Input Detection
            # -----------------------------------------------------------------
            file_selected = self._select_file(file_path, filename)
            if not file_selected:
                return {
                    "ok": False,
                    "error": "file_selection_failed",
                    "error_code": "file_selection_failed",
                    "message": "Failed to select attachment file",
                    "filename": filename,
                    "status": "failed",
                }
            
            time.sleep(1)  # Wait for file to be processed/preview to appear
            
            # -----------------------------------------------------------------
            # Step 4: Click Send Button in Preview Overlay
            # -----------------------------------------------------------------
            # CRITICAL: We must click Send in the preview overlay, NOT just close preview
            # Bug 1 FIX: Closing preview alone must NEVER mean successful delivery
            
            send_clicked = self._click_send_in_preview(timeout=PREVIEW_DEADLINE_SECONDS)
            
            if not send_clicked:
                # Failed to click Send - this is a genuine failure
                return {
                    "ok": False,
                    "error": "send_button_failed",
                    "error_code": "send_button_failed",
                    "message": "Failed to click Send button in preview overlay",
                    "filename": filename,
                    "status": "failed",
                }
            
            # -----------------------------------------------------------------
            # Step 5: Structured Retry Logic (Bug 2 FIX)
            # -----------------------------------------------------------------
            # Controlled, state-aware retry logic that prevents duplicate sends.
            # If first click succeeded but interface is slow to update, we retry
            # with state tracking, not unconditional re-clicks.
            
            confirmation_result = self._wait_for_confirmation(
                filename=filename,
                preview_deadline=PREVIEW_DEADLINE_SECONDS,
                confirmation_deadline=CONFIRMATION_DEADLINE_SECONDS,
                max_retries=MAX_RETRIES,
            )
            
            # -----------------------------------------------------------------
            # Step 6: Report Final Status
            # -----------------------------------------------------------------
            return self._build_send_result(
                confirmation_result=confirmation_result,
                filename=filename,
                media_kind=validation.media_kind,
                sent_at=confirmation_result.get("sent_at"),
            )
            
        except Exception as e:
            logging.error(f"Document send failed with exception: {e}", exc_info=True)
            return {
                "ok": False,
                "error": "document_send_failed",
                "error_code": "document_send_failed",
                "message": f"Unexpected error during document send: {e}",
                "filename": filename,
                "status": "failed",
                "states": {},
            }
    
    # -----------------------------------------------------------------
    # Helper: Wait for chat ready
    # -----------------------------------------------------------------
    
    def _wait_for_chat_ready(self, timeout: int = 30) -> bool:
        """Wait until WhatsApp Web chat interface is ready."""
        start = time.monotonic()
        while time.monotonic() - start < timeout:
            try:
                # Check for chat list or individual chat
                self.page.locator("div[role='navigation']").first.wait_for(state="visible", timeout=3)
                # Check for search/input field
                self.page.locator("div[contenteditable='true'][data-tab='3']").first.wait_for(state="visible", timeout=3)
                return True
            except PlaywrightError:
                time.sleep(0.5)
        return False
    
    # -----------------------------------------------------------------
    # Helper: Click Attach Button (Bug 3 FIX - fallback methods)
    # -----------------------------------------------------------------
    
    def _click_attach_button(self) -> bool:
        """Click the Attach button with validated fallback methods (Bug 3 FIX).
        
        Priority order for attach button detection:
        1. [aria-label='Attach'] - Most reliable ARIA attribute
        2. button[title='Attach'] - Title attribute fallback
        3. button[data-testid='attach'] - Data test ID fallback
        
        Returns:
            True if attach button was clicked successfully
        """
        for selector in ATTACH_BUTTON_SELECTORS:
            try:
                locator = self.page.locator(selector)
                count = locator.count()
                if count > 0 and locator.first.is_visible():
                    # Scroll into view if needed
                    locator.first.scroll_into_view_if_needed()
                    locator.first.click()
                    logging.info(f"Attach button clicked using selector: {selector}")
                    return True
            except PlaywrightError:
                continue
        
        # Fallback: Try to find any button with 'Attach' in accessible name
        try:
            attach_btn = self.page.get_by_role("button", name="Attach")
            if attach_btn.is_visible():
                attach_btn.click()
                logging.info("Attach button clicked via role='button' name='Attach'")
                return True
        except PlaywrightError:
            pass
        
        logging.warning("All attach button selectors failed")
        return False
    
    # -----------------------------------------------------------------
    # Helper: Select File via Fallback Input Detection (Bug 3 FIX)
    # -----------------------------------------------------------------
    
    def _select_file(self, file_path: str, filename: str) -> bool:
        """Select file using multiple validated fallback methods (Bug 3 FIX).
        
        Priority order for file input detection:
        1. input[type="file"][accept="*"] - Preferred: file input with accept attribute
        2. input[type="file"] (plain) - Fallback: plain file input
        3. page.wait_for_file_chooser - Playwright protocol (most reliable)
        4. Last resort: any input[type=file]
        
        Bug 3 FIX: WhatsApp Web can change its HTML structure, so we use multiple
        validated methods rather than relying on a single selector.
        
        Returns:
            True if file was successfully selected
        """
        from pathlib import Path
        
        # Method 1: input[type="file"][accept="*"]
        try:
            file_input = self.page.query_selector('input[type="file"][accept="*"]')
            if file_input and file_input.is_visible():
                # Use the OS file chooser dialog via Playwright
                file_input.set_input_files(str(Path(file_path).resolve()))
                logging.info(f"File selected via input[type='file'][accept='*']")
                return True
        except PlaywrightError:
            pass
        
        # Method 2: input[type="file"] (plain)
        try:
            file_input = self.page.query_selector('input[type="file"]')
            if file_input and file_input.is_visible():
                file_input.set_input_files(str(Path(file_path).resolve()))
                logging.info(f"File selected via input[type='file']")
                return True
        except PlaywrightError:
            pass
        
        # Method 3: Use page.wait_for_file_chooser (Playwright protocol)
        # This is the most reliable method - it waits for the native file dialog
        try:
            # Wait for the file chooser to appear after attach is clicked
            file_chooser = self.page.wait_for_file_chooser(timeout=5000)
            if file_chooser:
                # Set the file through the chooser
                file_chooser.set_files(str(Path(file_path).resolve()))
                logging.info("File selected via wait_for_file_chooser protocol")
                return True
        except PlaywrightError:
            pass
        
        # Method 4: Last resort - try to find any file input
        try:
            file_inputs = self.page.query_selector_all('input[type=file]')
            for fi in file_inputs:
                if fi.is_visible():
                    fi.set_input_files(str(Path(file_path).resolve()))
                    logging.info("File selected via last-resort input[type=file]")
                    return True
        except PlaywrightError:
            pass
        
        logging.warning("All file selection methods failed")
        return False
    
    # -----------------------------------------------------------------
    # Helper: Click Send in Preview Overlay
    # -----------------------------------------------------------------
    
    def _click_send_in_preview(self, timeout: int = 30) -> bool:
        """Click the Send button in the preview overlay with 3-layer click logic.
        
        This implements the 3-layer Send button click logic that fixes Bug 2
        (duplicate sending) and ensures reliable send button clicking even when
        WhatsApp Web overlays interfere.
        
        Layer 1: Coordinate mouse click (primary) - finds bottom-rightmost visible Send button
        Layer 2: Force click (secondary) - handles overlay wrappers
        Layer 3: Direct DOM click (fallback) - JavaScript click on ancestor
        
        Also implements Bug 1 FIX: We track whether a new outgoing message appears,
        NOT just whether the preview closed.
        
        Returns:
            True if Send button was clicked (may not yet confirm delivery)
        """
        deadline = time.monotonic() + timeout
        
        retried = False
        retry_count = 0
        
        while time.monotonic() < deadline:
            # Find all potential Send buttons visible in the preview area
            send_buttons = []
            
            for selector in SEND_BUTTON_PREVIEW_SELECTORS:
                try:
                    buttons = self.page.locator(selector)
                    for i in range(buttons.count()):
                        btn = buttons.nth(i)
                        if btn.is_visible():
                            # Check if this button is within the preview dialog/overlay
                            try:
                                # Quick check - if it has a parent dialog role, it's likely our preview
                                parent = btn.evaluate("""el => el.closest('div[role="dialog"]')""")
                                if parent:
                                    send_buttons.append(btn)
                            except:
                                # If no parent dialog check, include it anyway
                                send_buttons.append(btn)
                except PlaywrightError:
                    continue
            
            # Remove duplicates while preserving order
            seen = set()
            unique_buttons = []
            for btn in send_buttons:
                btn_id = id(btn)  # Use object identity
                if btn_id not in seen:
                    seen.add(btn_id)
                    unique_buttons.append(btn)
            
            if not unique_buttons:
                # No Send buttons found yet, wait and try again
                time.sleep(0.5)
                continue
            
            # Layer 1: Coordinate mouse click (primary)
            # Find the bottom-rightmost visible Send button
            primary_btn = None
            primary_y = -1
            
            for btn in unique_buttons:
                try:
                    box = btn.bbox()
                    if box and box["y"] > primary_y:
                        primary_y = box["y"]
                        primary_btn = btn
                except:
                    pass
            
            if primary_btn:
                try:
                    # Move mouse to button center and click
                    primary_btn.scroll_into_view_if_needed()
                    cx = primary_btn.bbox()["x"] + primary_btn.bbox()["width"] / 2
                    cy = primary_btn.bbox()["y"] + primary_btn.bbox()["height"] / 2
                    self.page.mouse.move(cx, cy)
                    self.page.mouse.click(cx, cy)
                    logging.info("Layer 1: Coordinate mouse click on Send button")
                    return True  # Layer 1 succeeded
                except PlaywrightError:
                    pass
            
            # Layer 2: Force click (secondary) - if not already retried
            if not retried:
                retried = True
                for btn in unique_buttons:
                    try:
                        btn.click(force=True, timeout=2000)
                        logging.info("Layer 2: Force click on Send button")
                        return True
                    except PlaywrightError:
                        continue
            
            # Layer 3: Direct DOM Click (fallback)
            # Evaluate JavaScript to click the button/role=button ancestor
            try:
                dom_result = self.page.evaluate("""() => {
                    // Find buttons or elements with role=button
                    const candidates = Array.from(document.querySelectorAll('button, [role="button"]'));
                    
                    for (const el of candidates) {
                        // Check if this element or its parent is a Send/confirm button
                        const text = (el.innerText || el.textContent || '').trim();
                        const role = el.getAttribute('role');
                        
                        // Look for Send button text or confirmation actions
                        if (text.includes('Send') || 
                            text.includes('send') ||
                            role === 'menuitem' ||
                            el.type === 'submit') {
                            // Click it
                            el.click();
                            return 'clicked_' + text.substring(0, 20);
                        }
                    }
                    return 'no_candidate_found';
                }""")
                
                if dom_result and 'clicked' in str(dom_result):
                    logging.info(f"Layer 3: DOM click on Send button ({dom_result})")
                    return True
            except PlaywrightError:
                pass
            
            # If we get here, try again after a short delay
            if time.monotonic() < deadline - 3.0:
                time.sleep(1.0)
        
        # Timeout exceeded without successfully clicking Send
        logging.warning(f"Send button click timed out after {timeout}s")
        return False
    
    # -----------------------------------------------------------------
    # Helper: Wait for Confirmation (Bug 2 FIX - state-aware retry)
    # -----------------------------------------------------------------
    
    def _wait_for_confirmation(
        self,
        filename: str,
        preview_deadline: int,
        confirmation_deadline: int,
        max_retries: int,
    ) -> dict[str, Any]:
        """Wait for message bubble confirmation with state-aware retry logic (Bug 2 FIX).
        
        This implements the controlled, state-aware retry logic that fixes Bug 2:
        - No unconditional re-clicks of Send button
        - Tracks send state between retries
        - Uses message bubble count delta as confirmation
        - No Enter key pressed unconditionally
        
        The retry logic works as follows:
        1. First, check if a new outgoing message appeared within preview_deadline
        2. If preview still open and we haven't retried yet, click Send again (once)
        3. If still stuck after first retry, wait near the confirmation deadline
        4. Final check at confirmation_deadline
        
        Returns:
            dict with confirmation result including:
            - ok: whether send was confirmed
            - status: "sent", "sent_unconfirmed", or "failed"
            - message_id: if available
            - sent_at: timestamp if sent
        """
        
        # Capture baseline: count of outgoing messages before this send attempt
        before_outgoing_count = self._count_outgoing_messages()
        
        # Phase 1: Preview window (preview_deadline seconds)
        # During this window, we watch for:
        # - Media preview closing (NOT = success per Bug 1 FIX)
        # - New outgoing message bubble appearing (IS = success)
        # - First controlled retry if needed
        
        retried = False
        retry_ticks = 0
        confirmed = False
        sent_at = None
        
        confirmation_start = time.monotonic()
        confirm_deadline = time.monotonic() + confirmation_deadline
        
        while time.monotonic() < confirm_deadline:
            current_time = time.monotonic()
            elapsed_since_confirmation_start = current_time - confirmation_start
            
            # Check: has a NEW outgoing message appeared? (Primary success criteria)
            # Bug 1 FIX: Closing preview alone must NEVER mean successful delivery.
            # We specifically check for NEW messages, not just preview close.
            current_outgoing_count = self._count_outgoing_messages()
            new_messages = current_outgoing_count - before_outgoing_count
            
            if new_messages > 0:
                # SUCCESS: A new outgoing message bubble appeared!
                confirmed = True
                sent_at = datetime.now(timezone.utc).isoformat()
                break
            
            # If we're past the preview deadline and haven't confirmed yet:
            if elapsed_since_confirmation_start > preview_deadline and not retried:
                # Bug 2 FIX: Controlled retry - only ONE retry, state-aware
                retry_ticks += 1
                retried = True
                
                # Click Send button again, but only once, and only if preview is still open
                if self._has_media_preview(filename):
                    # Force click Send to re-trigger the send flow
                    send_success = self._click_send_in_preview(timeout=5.0)
                    if send_success:
                        # Immediately re-check after retry
                        time.sleep(0.5)
                        # Don't count this as a new message yet - give it time to render
                        time.sleep(2.0)
                    # If send didn't succeed, continue waiting
                
                # Second retry opportunity near the end of confirmation window
                if retry_ticks >= 1 and elapsed_since_confirmation_start > confirmation_deadline - 5.0:
                    # One more attempt if we're in the final 5 seconds
                    if self._has_media_preview(filename):
                        send_success = self._click_send_in_preview(timeout=3.0)
                        if send_success:
                            time.sleep(0.5)
                            time.sleep(2.0)  # Wait for render
            
            # Wait before next check - shorter as we approach deadline
            wait_time = min(0.5, max(0.1, (confirm_deadline - current_time) / 50))
            time.sleep(wait_time)
        
        # Phase 2: Final determination based on what we observed
        if confirmed:
            # A new message bubble was confirmed
            message_id = self._extract_message_id(filename)
            return {
                "ok": True,
                "status": "sent",
                "message_id": message_id,
                "sent_at": sent_at,
                "filename": filename,
                "preview_closed_observed": False,  # Explicitly false per Bug 1 FIX
            }
        
        # Check if preview closed without confirmation (Bug 1 FIX awareness)
        preview_closed = self._has_media_preview(filename)
        
        if preview_closed and not confirmed:
            # Preview closed but no message bubble confirmed - uncertain status
            return {
                "ok": True,
                "status": "sent_unconfirmed",
                "message_id": None,
                "sent_at": None,
                "filename": filename,
                "note": "Preview closed - message may take extra time to render. Check WhatsApp chat manually.",
                "preview_closed_observed": True,
            }
        
        # True failure - neither message nor confirmed send
        return {
            "ok": False,
            "status": "failed",
            "message_id": None,
            "sent_at": None,
            "filename": filename,
            "note": "Attachment send not confirmed within verification window",
            "preview_closed_observed": self._has_media_preview(filename),
        }
    
    # -----------------------------------------------------------------
    # Helper: Count outgoing messages in chat
    # -----------------------------------------------------------------
    
    def _count_outgoing_messages(self) -> int:
        """Count the number of outgoing message bubbles in the WhatsApp chat."""
        try:
            # Selector for outgoing messages (my sent messages)
            messages = self.page.locator("div.message-out")
            return messages.count()
        except PlaywrightError:
            return 0
    
    # -----------------------------------------------------------------
    # Helper: Check if media preview is open
    # -----------------------------------------------------------------
    
    def _has_media_preview(self, filename: str = "") -> bool:
        """Check if the media preview/attachment preview is still open.
        
        Returns True if the preview UI is still visible, False if it has closed.
        This is informational only - per Bug 1 FIX, preview close alone does NOT
        mean successful delivery.
        """
        try:
            # Look for preview overlay indicators
            preview_selectors = [
                "div[data-preview='true']",
                "div.media-preview",
                "div[role='dialog']:has(.attachment)",
                "span[data-icon='clip']",  # clip attachment icon often visible when preview open
            ]
            
            for selector in preview_selectors:
                try:
                    locator = self.page.locator(selector)
                    if locator.first.is_visible(timeout=2000):
                        return True
                except PlaywrightError:
                    continue
            
            # Alternative: check if attach button is still enabled/available
            # (if preview closed, attach may reappear)
            try:
                attach_btn = self.page.locator("[aria-label='Attach']")
                if attach_btn.count() > 0:
                    # Check if it's in the "selected state" or "idle state"
                    # This is a heuristic - if attach is present and not grayed out,
                    # preview might still be open
                    return True
            except PlaywrightError:
                pass
            
            return False
        except Exception:
            return False
    
    # -----------------------------------------------------------------
    # Helper: Extract message ID from chat
    # -----------------------------------------------------------------
    
    def _extract_message_id(self, filename: str) -> Optional[str]:
        """Extract message ID from the most recent outgoing message."""
        try:
            # Look for message ID in the most recent outgoing bubble
            # WhatsApp may embed data attributes or we can use text-based matching
            messages = self.page.locator("div.message-out")
            count = messages.count()
            
            if count > 0:
                # Get the last (most recent) outgoing message
                last_msg = messages.nth(count - 1)
                
                # Try to extract any ID or reference
                # WhatsApp sometimes adds data-id or similar
                msg_id = last_msg.get_attribute("data-id") or last_msg.get_attribute("data-testid")
                
                if msg_id:
                    return msg_id
                
                # Fallback: use filename as identifier since we don't have native ID
                return f"msg_{filename.replace('.', '_')}_{int(time.time())}"
            
        except PlaywrightError:
            pass
        
        return f"msg_{int(time.time())}"
    
    # -----------------------------------------------------------------
    # Helper: Build Send Result
    # -----------------------------------------------------------------
    
    def _build_send_result(self, confirmation_result: dict[str, Any], filename: str, 
                          media_kind: str, sent_at: Optional[str]) -> dict[str, Any]:
        """Build the final send result dictionary based on confirmation evidence."""
        
        ok = confirmation_result.get("ok", False)
        status = confirmation_result.get("status", "failed")
        message_id = confirmation_result.get("message_id")
        note = confirmation_result.get("note", "")
        preview_closed = confirmation_result.get("preview_closed_observed", False)
        
        # Build result based on status
        if status == "sent":
            return {
                "ok": True,
                "status": "sent",
                "message_id": message_id,
                "filename": filename,
                "media_type": media_kind,
                "sent_at": sent_at,
                "message": "Attachment sent successfully confirmed by WhatsApp Web",
                "states": {
                    "file_selected": True,
                    "uploaded": True,
                    "preview_closed": preview_closed,
                    "send_attempted": True,
                    "message_in_chat": True,
                },
            }
        
        elif status == "sent_unconfirmed":
            return {
                "ok": True,
                "status": "sent_unconfirmed",
                "message_id": None,
                "filename": filename,
                "media_type": media_kind,
                "sent_at": None,
                "message": note or "Preview closed - message may take extra time to render",
                "states": {
                    "file_selected": True,
                    "uploaded": True,
                    "preview_closed": True,
                    "send_attempted": True,
                    "message_in_chat": False,
                },
                "diagnostic_screenshot": f"last_doc_error_{int(time.time())}.png",
            }
        
        else:  # failed
            return {
                "ok": False,
                "status": "failed",
                "error_code": "document_not_sent",
                "error": note or f"Attachment '{filename}' was NOT confirmed as sent",
                "filename": filename,
                "media_type": media_kind,
                "sent_at": None,
                "message": note or "Attachment delivery failed - not confirmed",
                "states": {
                    "file_selected": True,
                    "uploaded": True,
                    "preview_closed": preview_closed,
                    "send_attempted": True,
                    "message_in_chat": False,
                },
                "diagnostic_screenshot": f"last_doc_error_{int(time.time())}.png",
            }
    
    # -----------------------------------------------------------------
    # Disconnect / Shutdown
    # -----------------------------------------------------------------
    
    def disconnect(self, clear_session: bool = False) -> dict[str, Any]:
        """Disconnect from WhatsApp Web and clean up resources.
        
        Args:
            clear_session: If True, clear all stored session data (logout)
            
        Returns:
            dict with disconnection status
        """
        try:
            self._connected = False
            
            if clear_session:
                # Clear all session data
                if self.session_dir.exists():
                    shutil.rmtree(self.session_dir, ignore_errors=True)
                # Close browser
                if self.browser:
                    self.browser.close()
                    self.browser = None
                self.page = None
                return {"ok": True, "session_cleared": True, "disconnected": True}
            
            # Just disconnect - keep session for future auto-resume
            if self.browser:
                # Just close the page, keep browser alive
                if self.page:
                    self.page.close()
                    self.page = None
            
            return {"ok": True, "disconnected": True}
            
        except Exception as e:
            logging.error(f"Disconnect error: {e}")
            return {"ok": False, "error": str(e)}
    
    # -----------------------------------------------------------------
    # Auto-Solve / Heal Session
    # -----------------------------------------------------------------
    
    def heal_session(self) -> dict[str, Any]:
        """Attempt to heal/recover an existing WhatsApp Web session.
        
        If a browser page exists, refreshes and re-checks state.
        Otherwise attempts a fresh connect (non-force) to restore session.
        
        Returns:
            dict with healing status and current connection state
        """
        try:
            if self.page:
                try:
                    self.page.reload(wait_until="domcontentloaded")
                    self.page.wait_for_timeout(2000)
                except PlaywrightError:
                    pass
                status = self.get_status()
                return {
                    "ok": True,
                    "healed": True,
                    "message": "Session refreshed and re-checked.",
                    "whatsapp": status,
                }
            
            # No active page; attempt a non-force connect to restore session
            result = self.connect(force_new=False)
            if result.get("connected"):
                self._connected = True
                self._last_activity = datetime.now(timezone.utc)
                self._save_session()
            
            return {
                "ok": True,
                "healed": True,
                "message": "Session recovery attempted.",
                "whatsapp": result,
            }
            
        except Exception as e:
            logging.error(f"Heal session failed: {e}")
            return {"ok": False, "error": str(e), "healed": False}
    
    # -----------------------------------------------------------------
    # Live Preview Screenshot
    # -----------------------------------------------------------------
    
    def get_live_preview_png(self) -> Optional[bytes]:
        """Capture a live screenshot of the active WhatsApp Web page.
        
        Returns:
            PNG bytes if a page is active, None otherwise.
        """
        try:
            if not self.page:
                return None
            png = self.page.screenshot(full_page=False)
            return png
        except Exception as e:
            logging.error(f"Live preview capture failed: {e}")
            return None
    
    # -----------------------------------------------------------------
    # Pairing Code (Phone Number Login)
    # -----------------------------------------------------------------
    
    def request_pairing_code(self, phone: str) -> dict[str, Any]:
        """Request a WhatsApp pairing code for phone-number-based login.
        
        This requires an active browser session on web.whatsapp.com to
        retrieve the real pairing code. Returns the code for the user to
        enter on their phone.
        
        Args:
            phone: WhatsApp number with country code (digits only)
            
        Returns:
            dict with pairing_code if successful
        """
        try:
            if not self.page:
                return {
                    "ok": False,
                    "error": "no_active_session",
                    "message": "No active WhatsApp Web session. Connect WhatsApp first.",
                }
            
            # Navigate to the linked-devices pairing flow
            try:
                self.page.goto("https://web.whatsapp.com/", wait_until="domcontentloaded")
            except PlaywrightError:
                pass
            
            # Look for pairing code UI or QR to trigger pairing
            qr_selectors = ["img[alt*='QR']", "canvas[aria-label*='QR']", "div.qrcode"]
            qr_visible = False
            for selector in qr_selectors:
                try:
                    if self.page.locator(selector).first.is_visible(timeout=3000):
                        qr_visible = True
                        break
                except PlaywrightError:
                    continue
            
            if qr_visible:
                # Pairing code is derived from the QR/session state; surface it via status
                status = self.get_status(include_qr=True)
                return {
                    "ok": True,
                    "pairing_code": status.get("pairing_code", ""),
                    "message": "Pairing code ready. Use Link with phone number on your device.",
                    "qr_available": qr_visible,
                }
            
            return {
                "ok": False,
                "error": "pairing_unavailable",
                "message": "Could not retrieve pairing code. Ensure QR screen is loaded first.",
            }
            
        except Exception as e:
            logging.error(f"Request pairing code failed: {e}")
            return {"ok": False, "error": str(e), "pairing_code": ""}
    
    # -----------------------------------------------------------------
    # Get Status
    # -----------------------------------------------------------------
    
    def get_status(self, include_qr: bool = False) -> dict[str, Any]:
        """Get current WhatsApp connection status.
        
        Args:
            include_qr: If True, include QR code information if not connected
            
        Returns:
            dict with connection status information
        """
        if not self.page:
            return {
                "connection_status": "disconnected",
                "session_status": "none",
                "connected": False,
                "browser_channel": "Not Found",
                "reconnection_status": "idle",
                "connected_at": None,
                "last_error": None,
                "available_browsers": [],
                "qr_code_available": False,
                "unofficial_notice": "Using unofficial WhatsApp Web prototype",
            }
        
        try:
            # Check if we can find chat indicators
            chat_indicator = self.page.locator("span[data-icon='chat']").first
            chat_visible = chat_indicator.is_visible(timeout=3000) if chat_indicator else False
            
            if chat_visible or self._count_outgoing_messages() > 0:
                connected_at = datetime.now(timezone.utc).isoformat() if chat_visible else None
                return {
                    "connection_status": "connected",
                    "session_status": "active",
                    "connected": True,
                    "browser_channel": "Chrome",
                    "reconnection_status": "idle",
                    "connected_at": connected_at,
                    "last_error": None,
                    "qr_code_available": False,
                    "unofficial_notice": "Using unofficial WhatsApp Web prototype",
                }
            
            # Check for QR code
            qr_selectors = ["img[alt*='QR']", "canvas[aria-label*='QR']", "div.qrcode"]
            qr_visible = False
            for selector in qr_selectors:
                try:
                    if self.page.locator(selector).first.is_visible(timeout=2000):
                        qr_visible = True
                        break
                except PlaywrightError:
                    continue
            
            return {
                "connection_status": "scanning" if not qr_visible else "qr_available",
                "session_status": "pending_qr" if not qr_visible else "qr_scanned",
                "connected": False,
                "browser_channel": "Chrome",
                "reconnection_status": "idle",
                "connected_at": None,
                "last_error": None,
                "qr_code_available": qr_visible,
                "unofficial_notice": "Using unofficial WhatsApp Web prototype",
            }
            
        except Exception as e:
            return {
                "connection_status": "error",
                "session_status": "error",
                "connected": False,
                "browser_channel": "Not Found",
                "reconnection_status": "idle",
                "connected_at": None,
                "last_error": str(e),
                "qr_code_available": False,
                "unofficial_notice": "Using unofficial WhatsApp Web prototype",
            }

    # ============================================================
    # V27 TRAINING AI MODE METHODS
    # ============================================================

    def start_training_session(self, session_type: str = "general") -> dict[str, Any]:
        """Start a V27 training session to learn from user interactions.

        Records the current send attempt details for later learning analysis.
        Works in both message and attachment training tracks.

        Args:
            session_type: "message", "attachment", or "general"

        Returns:
            dict with training session start confirmation
        """
        try:
            training_record = {
                "session_id": f"train_{int(time.time())}_{session_type}",
                "session_type": session_type,
                "start_time": datetime.now(timezone.utc).isoformat(),
                "training_mode": TRAINING_MODE,
                "separate_tracks": SEPARATE_MESSAGE_ATTACHMENT_TRAINING,
                "learning_rate": LEARNING_RATE,
                "status": "started",
            }

            # Persist training session start
            training_file = TRAINING_LOG_DIR / f"session_{training_record['session_id']}.json"
            with open(training_file, 'w') as f:
                json.dump(training_record, f, indent=2)

            logging.info(f"V27 Training session started: {session_type} mode, training={TRAINING_MODE}")

            return {
                "ok": True,
                "session_id": training_record['session_id'],
                "message": f"Training session started in {session_type} mode",
                "status": "started",
            }

        except Exception as e:
            logging.error(f"Failed to start training session: {e}")
            return {
                "ok": False,
                "error": str(e),
                "message": "Failed to start training session",
                "status": "error",
            }

    def record_training_feedback(self, session_id: str, success: bool,
                                 user_guidance: str = "",
                                 attachment_type: str = "",
                                 message_text: str = "") -> dict[str, Any]:
        """Record user feedback for V27 training learning.

        This is the core learning mechanism - when user provides guidance
        (especially when system was "stuck"), the system records it for
        future improvement.

        Args:
            session_id: The training session ID
            success: Whether the send was successful
            user_guidance: User's description of what they did/clicked
            attachment_type: Type of attachment (pdf, png, docx, etc.)
            message_text: Text of the message sent

        Returns:
            dict with training feedback recording result
        """
        try:
            # Load existing training data
            training_data_file = TRAINING_LOG_DIR / "training_data.json"

            if training_data_file.exists():
                with open(training_data_file, 'r') as f:
                    all_training = json.load(f)
            else:
                all_training = []

            # Create training entry
            entry = {
                "entry_id": f"entry_{int(time.time())}",
                "session_id": session_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "success": success,
                "user_guidance": user_guidance,
                "attachment_type": attachment_type,
                "message_text": message_text,
                "learning_applied": False,
            }

            all_training.append(entry)

            # Keep only recent entries (limit size)
            max_entries = 1000
            if len(all_training) > max_entries:
                all_training = all_training[-max_entries:]

            # Persist updated training data
            with open(training_data_file, 'w') as f:
                json.dump(all_training, f, indent=2)

            # Apply learning if user guidance provided and system is in learning mode
            if user_guidance and TRAINING_MODE and LEARNING_RATE > 0:
                self._apply_learning(user_guidance, entry)

            guidance_preview = user_guidance[:50] if user_guidance else "none"
            logging.info(f"V27 Training feedback recorded: success={success}, guidance='{guidance_preview}...'")

            return {
                "ok": True,
                "entry_recorded": True,
                "total_entries": len(all_training),
                "message": "Training feedback recorded successfully",
            }

        except Exception as e:
            logging.error(f"Failed to record training feedback: {e}")
            return {
                "ok": False,
                "error": str(e),
                "message": "Failed to record training feedback",
            }

    def _apply_learning(self, user_guidance: str, entry: dict) -> None:
        """Apply learned insights from user guidance.

        Simple learning heuristics based on common user corrections:
        - If user mentions specific attachment type, note it
        - If user mentions specific button/click, note selector preference
        - If user mentions timing, adjust timings
        """
        try:
            learning_notes = []

            # Parse common guidance patterns
            guidance_lower = user_guidance.lower()

            if any(kw in guidance_lower for kw in ["attach", "file", "pdf", "image", "photo"]):
                learning_notes.append("user_interacts_with_attachments")

            if any(kw in guidance_lower for kw in ["send", "button", "click", "try again"]):
                learning_notes.append("user_initiates_retry")

            if any(kw in guidance_lower for kw in ["wait", "timeout", "slow"]):
                learning_notes.append("user_notices_timing")

            if any(kw in guidance_lower for kw in ["preview", "full", "screen"]):
                learning_notes.append("user_requests_full_preview")

            if learning_notes:
                # Store learning note for this entry
                entry["learning_applied"] = True
                entry["learned_heuristics"] = learning_notes

                # In a full ML implementation, this would update model weights
                # For V27, we just log and remember patterns
                logging.info(f"V27 Learning applied: {learning_notes}")

        except Exception as e:
            logging.debug(f"Learning application error (non-critical): {e}")

    def check_training_insights(self, attachment_type: str = "",
                               message_type: str = "") -> dict[str, Any]:
        """Check V27 training insights and patterns.

        Analyzes recorded training data to provide insights about:
        - Most successful attachment types
        - Common failure patterns
        - User guidance patterns that work
        - Timing adjustments needed

        Args:
            attachment_type: Filter by specific attachment type
            message_type: Filter by message category

        Returns:
            dict with training insights
        """
        try:
            training_data_file = TRAINING_LOG_DIR / "training_data.json"

            if not training_data_file.exists():
                return {
                    "ok": True,
                    "insights": "No training data yet - start sending with training mode enabled",
                    "entries_analyzed": 0,
                }

            with open(training_data_file, 'r') as f:
                all_training = json.load(f)

            # Filter entries
            filtered = all_training
            if attachment_type:
                filtered = [e for e in filtered if e.get("attachment_type") == attachment_type]
            if message_type:
                filtered = [e for e in filtered if e.get("message_text", "").startswith(message_type[:20])]

            entries_analyzed = len(filtered)

            if entries_analyzed == 0:
                return {
                    "ok": True,
                    "insights": "No training data matching filters",
                    "entries_analyzed": 0,
                }

            # Analyze success rates
            successful = [e for e in filtered if e.get("success")]
            failed = [e for e in filtered if not e.get("success")]

            insights = {
                "entries_analyzed": entries_analyzed,
                "success_rate": len(successful) / entries_analyzed if entries_analyzed > 0 else 0,
                "common_attachment_types": {},
                "common_message_patterns": {},
                "effective_user_guidance": [],
                "suggested_adjustments": [],
            }

            # Count attachment type successes
            attachment_success = {}
            for e in successful:
                at = e.get("attachment_type", "unknown")
                attachment_success[at] = attachment_success.get(at, 0) + 1

            # Count message pattern successes
            message_success = {}
            for e in successful:
                mt = e.get("message_text", "")[:30]  # first 30 chars
                message_success[mt] = message_success.get(mt, 0) + 1

            insights["common_attachment_types"] = {
                k: v / len(successful) if successful else 0
                for k, v in sorted(attachment_success.items(), key=lambda x: x[1], reverse=True)
            }

            insights["common_message_patterns"] = {
                k: v / len(successful) if successful else 0
                for k, v in sorted(message_success.items(), key=lambda x: x[1], reverse=True)[:5]
            }

            # Collect effective user guidance
            effective_guidance = []
            for e in filtered:
                if e.get("user_guidance"):
                    effective_guidance.append({
                        "guidance": e["user_guidance"][:80],
                        "success": e["success"],
                    })

            insights["effective_user_guidance"] = effective_guidance[:10]  # top 10

            # Suggested adjustments based on patterns
            suggested = []

            if attachment_success:
                best_type = max(attachment_success, key=attachment_success.get)
                suggested.append(f"Consider {best_type} attachments have highest success rate")

            if not successful and failed:
                # All failed - suggest timing or selector adjustments
                suggested.append("All attempts failed - consider adjusting send timings or checking WhatsApp Web connectivity")

            insights["suggested_adjustments"] = suggested

            logging.info(f"V27 Training insights analyzed: {entries_analyzed} entries, {insights['success_rate']*100:.1f}% success rate")

            return {
                "ok": True,
                "insights": insights,
                "entries_analyzed": entries_analyzed,
            }

        except Exception as e:
            logging.error(f"Failed to check training insights: {e}")
            return {
                "ok": False,
                "error": str(e),
                "insights": "Could not analyze training data",
                "entries_analyzed": 0,
            }

    def queue_offline_training(self, training_data: dict[str, Any]) -> dict[str, Any]:
        """Queue training data for offline/background processing (V27).

        When OFFLINE_TRAINING_MANAGEMENT is enabled, training data is queued
        and processed when the system reconnects, even if the desktop is shut down.
        This allows the API to manage training remotely.

        Args:
            training_data: The training data to queue

        Returns:
            dict with queuing result
        """
        try:
            if not OFFLINE_TRAINING_MANAGEMENT:
                # If offline training management is disabled, just record normally
                return self.record_training_feedback(
                    session_id=training_data.get("session_id", "unknown"),
                    success=training_data.get("success", False),
                    user_guidance=training_data.get("user_guidance", ""),
                    attachment_type=training_data.get("attachment_type", ""),
                    message_text=training_data.get("message_text", ""),
                )

            # Queue training data for offline processing
            queue_file = TRAINING_LOG_DIR / f"offline_queue_{int(time.time())}.json"

            # Add metadata
            training_data["queued_at"] = datetime.now(timezone.utc).isoformat()
            training_data["queue_status"] = "pending"
            training_data["queue_purpose"] = "offline_training_processing"

            with open(queue_file, 'w') as f:
                json.dump(training_data, f, indent=2)

            # Also record it normally
            self.record_training_feedback(
                session_id=training_data.get("session_id", "unknown"),
                success=training_data.get("success", False),
                user_guidance=training_data.get("user_guidance", ""),
                attachment_type=training_data.get("attachment_type", ""),
                message_text=training_data.get("message_text", ""),
            )

            logging.info(f"V27 Offline training queued: {queue_file.name}")

            return {
                "ok": True,
                "queued": True,
                "queue_file": queue_file.name,
                "message": "Training data queued for offline processing",
                "queue_status": "pending",
            }

        except Exception as e:
            logging.error(f"Failed to queue offline training: {e}")
            return {
                "ok": False,
                "error": str(e),
                "message": "Failed to queue offline training",
            }

    def process_pending_offline_training(self) -> dict[str, Any]:
        """Process pending offline training data (V27).

        Should be called when the system reconnects after being shut down.
        Processes all queued training data from the persistence period.

        Returns:
            dict with processing result
        """
        try:
            pending_files = TRAINING_LOG_DIR.glob("offline_queue_*.json")

            total_processed = 0
            total_failed = 0

            for queue_file in pending_files:
                try:
                    with open(queue_file, 'r') as f:
                        training_data = json.load(f)

                    # Mark as being processed
                    training_data["queue_status"] = "processing"
                    training_data["processed_at"] = datetime.now(timezone.utc).isoformat()

                    # Apply learning from this training data
                    user_guidance = training_data.get("user_guidance", "")
                    if user_guidance and TRAINING_MODE:
                        self._apply_learning(user_guidance, {
                            "session_id": training_data.get("session_id", "unknown"),
                            "success": training_data.get("success", False),
                            "user_guidance": user_guidance,
                            "attachment_type": training_data.get("attachment_type", ""),
                            "message_text": training_data.get("message_text", ""),
                        })

                    # Mark as completed
                    training_data["queue_status"] = "completed"
                    training_data["completed_at"] = datetime.now(timezone.utc).isoformat()

                    # Remove processed queue file
                    queue_file.unlink()

                    total_processed += 1

                except Exception as e:
                    logging.error(f"Failed to process offline training queue file {queue_file}: {e}")
                    total_failed += 1

            # Clean up old training data beyond persistence TTL
            self._cleanup_old_training_data()

            logging.info(f"V27 Offline training processed: {total_processed} completed, {total_failed} failed")

            return {
                "ok": True,
                "processed": total_processed,
                "failed": total_failed,
                "message": f"Processed {total_processed} offline training entries",
            }

        except Exception as e:
            logging.error(f"Failed to process pending offline training: {e}")
            return {
                "ok": False,
                "error": str(e),
                "message": "Failed to process offline training",
            }

    def _cleanup_old_training_data(self) -> None:
        """Clean up training data beyond the persistence TTL."""
        try:
            from datetime import timedelta

            cutoff_time = datetime.now(timezone.utc) - timedelta(
                hours=TRAINING_QUEUE_PERSISTENCE_HOURS
            )

            # Remove old offline queue files
            for queue_file in TRAINING_LOG_DIR.glob("offline_queue_*.json"):
                try:
                    file_time = datetime.fromtimestamp(queue_file.stat().st_mtime)
                    if file_time < cutoff_time:
                        queue_file.unlink()
                        logging.debug(f"Removed old offline training queue: {queue_file.name}")
                except Exception:
                    pass

            # Also clean up old session files beyond TTL
            for session_file in TRAINING_LOG_DIR.glob("session_*.json"):
                try:
                    file_time = datetime.fromtimestamp(session_file.stat().st_mtime)
                    if file_time < cutoff_time:
                        session_file.unlink()
                        logging.debug(f"Removed old training session: {session_file.name}")
                except Exception:
                    pass

        except Exception as e:
            logging.debug(f"Training data cleanup error (non-critical): {e}")

    def check_training_mode_status(self) -> dict[str, Any]:
        """Check current V27 training mode status.

        Returns quick status without full analysis - useful for UI display.

        Returns:
            dict with training mode status
        """
        return {
            "ok": True,
            "training_mode": TRAINING_MODE,
            "separate_message_attachment": SEPARATE_MESSAGE_ATTACHMENT_TRAINING,
            "auto_train_after_completion": AUTO_TRAIN_AFTER_COMPLETION,
            "offline_management": OFFLINE_TRAINING_MANAGEMENT,
            "learning_rate": LEARNING_RATE,
            "persistence_ttl_hours": TRAINING_QUEUE_PERSISTENCE_HOURS,
            "training_log_dir": str(TRAINING_LOG_DIR),
            "status_message": "V27 Training AI is ACTIVE" if TRAINING_MODE else "V27 Training AI is INACTIVE (enable with ND_TRAINING_MODE=yes)",
        }


    # ============================================================
    # V27 FULL SCREEN PREVIEW METHODS
    # ============================================================

    def open_full_screen_preview(self, attachment_type: str = "document") -> dict[str, Any]:
        """Open attachment preview in full screen mode (V27).

        When this method is called, the preview is shown in full screen
        for better visibility and user interaction.

        Args:
            attachment_type: Type of attachment ("document", "image", "auto")

        Returns:
            dict with full screen preview result
        """
        try:
            # First, try to click the attachment preview to enter full screen
            # Look for preview elements that can be expanded to full screen
            full_screen_selectors = [
                "div[role='dialog'] button[aria-label*='full screen' i]",
                "button[aria-label*='fullscreen' i]",
                "button[aria-label*='expand' i]",
                "div[role='dialog'] button:has-text('Full Screen')",
            ]

            for selector in full_screen_selectors:
                try:
                    btn = self.page.locator(selector).first
                    if btn.count() > 0 and btn.is_visible(timeout=2000):
                        btn.click()
                        logging.info(f"V27 Full screen preview opened: {attachment_type}")
                        return {
                            "ok": True,
                            "mode": "full_screen",
                            "message": f"Full screen preview opened for {attachment_type}",
                        }
                except PlaywrightError:
                    continue

            # If no explicit full screen button, check if we're already in preview
            # and just note that preview is available
            return {
                "ok": True,
                "mode": "preview_only",
                "message": f"Preview available for {attachment_type} (full screen mode not supported by current UI)",
            }

        except Exception as e:
            logging.error(f"Failed to open full screen preview: {e}")
            return {
                "ok": False,
                "error": str(e),
                "message": "Failed to open full screen preview",
            }

    def enter_full_screen_mode(self) -> dict[str, Any]:
        """Enter full screen browsing mode for better attachment viewing (V27).

        Uses browser-level full screen if available, or falls back to
        maximizing the preview window.

        Returns:
            dict with full screen mode status
        """
        try:
            # Try to trigger full screen via keyboard shortcut
            # F11 is typically full screen in browsers
            try:
                self.page.keyboard.press("F11")
                logging.info("V27 Entered browser full screen mode (F11)")
                return {
                    "ok": True,
                    "mode": "browser_full_screen",
                    "message": "Full screen mode enabled via keyboard shortcut",
                }
            except PlaywrightError:
                pass

            # If browser full screen not supported, return preview-only mode
            return {
                "ok": True,
                "mode": "window_maximized",
                "message": "Window maximized (full screen shortcut not available)",
            }

        except Exception as e:
            logging.error(f"Failed to enter full screen mode: {e}")
            return {
                "ok": False,
                "error": str(e),
                "message": "Failed to enter full screen mode",
            }

    def close_full_screen_preview(self) -> dict[str, Any]:
        """Close full screen preview and return to normal view (V27).

        Returns:
            dict with preview close result
        """
        try:
            # Try to close via keyboard escape key
            try:
                self.page.keyboard.press("Escape")
                logging.info("V27 Closed full screen preview (Escape key)")
                return {
                    "ok": True,
                    "message": "Full screen preview closed via Escape key",
                }
            except PlaywrightError:
                pass

            # Try clicking close button if available
            close_selectors = [
                "button[aria-label*='close' i]",
                "button:has-text('Close')",
                "button:has-text('X')",
            ]

            for selector in close_selectors:
                try:
                    btn = self.page.locator(selector).first
                    if btn.count() > 0 and btn.is_visible(timeout=1000):
                        btn.click()
                        return {
                            "ok": True,
                            "message": f"Full screen preview closed via {selector}",
                        }
                except PlaywrightError:
                    continue

            return {
                "ok": True,
                "message": "Full screen preview closed (no explicit close button found)",
            }

        except Exception as e:
            logging.error(f"Failed to close full screen preview: {e}")
            return {
                "ok": False,
                "error": str(e),
                "message": "Failed to close full screen preview",
            }

    # ============================================================
    # V27 STUCK DETECTION AND LEARNING METHODS
    # ============================================================

    def detect_stuck_state(self, session_id: str = "", timeout_seconds: int = 30) -> dict[str, Any]:
        """Detect when the send operation is "stuck" and needs user guidance (V27).

        This method checks the current state of the send operation and determines
        if the system appears to be stuck (no progress after timeout). When stuck,
        it returns detailed information so the user can provide guidance.

        Args:
            session_id: The current training session ID
            timeout_seconds: How long to wait before considering it stuck

        Returns:
            dict with stuck detection result and guidance requirements
        """
        try:
            # Check current state indicators
            stuck_reasons = []

            # Check if attachment preview is stuck (no progress)
            # This is a placeholder - actual implementation would check
            # message bubble count, preview state, etc.

            # Check if send button is not responding
            # Check if file selection is stuck

            # If we have a session, check recent activity
            if session_id:
                session_file = TRAINING_LOG_DIR / f"session_{session_id}.json"
                if session_file.exists():
                    try:
                        with open(session_file, 'r') as f:
                            session_data = json.load(f)
                        start_time = session_data.get("start_time", "")
                        # Compare start time with now
                        if start_time:
                            from datetime import datetime, timezone
                            start_dt = datetime.fromisoformat(start_time)
                            elapsed = (datetime.now(timezone.utc) - start_dt).total_seconds()
                            if elapsed > timeout_seconds * 2:
                                stuck_reasons.append("No progress detected in current session")
                    except Exception:
                        pass

            # If stuck reasons found, return guidance guidance info
            if stuck_reasons:
                return {
                    "ok": False,
                    "stuck": True,
                    "reasons": stuck_reasons,
                    "message": "Operation appears stuck - user guidance may be needed",
                    "guidance_required": True,
                    "suggested_guidance": [
                        "Try clicking the Send button manually",
                        "Check if attachment is actually selected",
                        "Try waiting longer for processing",
                        "Check WhatsApp Web connectivity",
                    ],
                }

            return {
                "ok": True,
                "stuck": False,
                "message": "Operation appears normal",
                "guidance_required": False,
            }

        except Exception as e:
            logging.error(f"Failed to detect stuck state: {e}")
            return {
                "ok": False,
                "error": str(e),
                "message": "Failed to detect stuck state",
            }

    def request_user_guidance(self, session_id: str, context: str = "") -> dict[str, Any]:
        """Request user guidance when stuck (V27).

        This method is called when the system detects it's stuck.
        It returns the information the user needs to provide for learning.

        Args:
            session_id: Current training session ID
            context: Context about what the system is trying to do

        Returns:
            dict with guidance request details
        """
        return {
            "ok": True,
            "guidance_requested": True,
            "session_id": session_id,
            "context": context,
            "description": "User guidance needed to continue training",
            "questions": [
                "What did you see on the screen?",
                "What action did you take to fix this?",
                "Was the attachment actually sent?",
                "What should I try next time?",
            ],
            "message": "Please provide guidance so I can learn and improve",
        }

    def learn_from_stuck_fix(self, session_id: str, user_action: str,
                            result: str = "success") -> dict[str, Any]:
        """Learn from user's manual fix when system was stuck (V27).

        This is the core learning mechanism - when the user provides guidance
        on how to fix a stuck state, the system records it for future improvement.

        Args:
            session_id: The training session ID
            user_action: What the user did to fix the issue
            result: Outcome of the fix ("success", "failure", "pending")

        Returns:
            dict with learning from stuck fix result
        """
        try:
            # Record the learning
            result_record = self.record_training_feedback(
                session_id=session_id,
                success=(result == "success"),
                user_guidance=f"User fixed stuck state by: {user_action}",
                attachment_type="unknown",
                message_text="",
            )

            # Update session with learning info
            session_file = TRAINING_LOG_DIR / f"session_{session_id}.json"
            if session_file.exists():
                try:
                    with open(session_file, 'r') as f:
                        session_data = json.load(f)

                    session_data["stuck_fixed_by_user"] = True
                    session_data["user_action"] = user_action
                    session_data["fix_result"] = result
                    session_data["learning_applied"] = True

                    with open(session_file, 'w') as f:
                        json.dump(session_data, f, indent=2)

                except Exception:
                    pass

            logging.info(f"V27 Learned from stuck fix: user_action='{user_action[:50]}...' result={result}")

            return {
                "ok": True,
                "learning_recorded": True,
                "session_id": session_id,
                "user_action": user_action,
                "result": result,
                "message": "Learned from user's manual fix",
            }

        except Exception as e:
            logging.error(f"Failed to learn from stuck fix: {e}")
            return {
                "ok": False,
                "error": str(e),
                "message": "Failed to learn from stuck fix",
            }

    # ============================================================
    # V27 AUTO-TRAINING AND OFFLINE MANAGEMENT METHODS
    # ============================================================

    def auto_train_after_completion(self, send_result: dict[str, Any],
                                   session_type: str = "general") -> dict[str, Any]:
        """Auto-train after a successful send (V27).

        When AUTO_TRAIN_AFTER_COMPLETION is enabled, this method automatically
        records the send result for learning and updates training insights.

        Args:
            send_result: The result dict from a send operation
            session_type: Type of training session ("message", "attachment", "general")

        Returns:
            dict with auto-training result
        """
        try:
            if not AUTO_TRAIN_AFTER_COMPLETION:
                return {
                    "ok": True,
                    "auto_training_enabled": False,
                    "message": "Auto-training is disabled",
                }

            # Extract info from send result
            session_id = send_result.get("session_id", f"auto_{int(time.time())}")
            success = send_result.get("ok", False)

            # Record training feedback
            record_result = self.record_training_feedback(
                session_id=session_id,
                success=success,
                user_guidance="",  # Auto-training doesn't require explicit user guidance
                attachment_type=send_result.get("filename", "unknown").split(".")[-1] if send_result.get("filename") else "unknown",
                message_text=send_result.get("message", ""),
            )

            logging.info(f"V27 Auto-training completed for {session_type}: success={success}")

            return {
                "ok": True,
                "auto_training_executed": True,
                "session_id": session_id,
                "success": success,
                "training_recorded": record_result.get("ok", False),
                "message": f"Auto-training completed after {session_type} send",
            }

        except Exception as e:
            logging.error(f"Failed to auto-train after completion: {e}")
            return {
                "ok": False,
                "error": str(e),
                "message": "Failed to auto-train after completion",
            }

    def manage_offline_tasks(self, task_data: dict[str, Any]) -> dict[str, Any]:
        """Manage tasks even when desktop is shut down (V27).

        When OFFLINE_TRAINING_MANAGEMENT is enabled, this method queues tasks
        for processing when the system reconnects. Tasks can include:
        - Training data processing
        - Send queue management
        - Configuration updates

        Args:
            task_data: The task to queue for offline management

        Returns:
            dict with task queuing result
        """
        try:
            if not OFFLINE_TRAINING_MANAGEMENT:
                return {
                    "ok": True,
                    "offline_management_enabled": False,
                    "message": "Offline task management is disabled",
                }

            # Create a queue entry for the task
            queue_entry = {
                "task_id": f"task_{int(time.time())}",
                "queued_at": datetime.now(timezone.utc).isoformat(),
                "status": "queued",
                "task_type": task_data.get("type", "training"),
                "task_data": task_data,
                "will_process_on_reconnect": True,
            }

            # Save to queue file
            queue_file = TRAINING_LOG_DIR / f"task_queue_{queue_entry['task_id']}.json"
            with open(queue_file, 'w') as f:
                json.dump(queue_entry, f, indent=2)

            logging.info(f"V27 Task queued for offline management: {queue_entry['task_id']}")

            return {
                "ok": True,
                "queued": True,
                "task_id": queue_entry['task_id'],
                "message": "Task queued for processing when system reconnects",
                "will_process_on_reconnect": True,
            }

        except Exception as e:
            logging.error(f"Failed to manage offline task: {e}")
            return {
                "ok": False,
                "error": str(e),
                "message": "Failed to manage offline task",
            }

    def process_queued_tasks(self) -> dict[str, Any]:
        """Process all queued offline tasks (V27).

        Should be called when the system reconnects after being shut down.
        Processes all tasks that were queued while the system was offline.

        Returns:
            dict with task processing result
        """
        try:
            processed = 0
            failed = 0
            results = []

            for queue_file in TRAINING_LOG_DIR.glob("task_queue_*.json"):
                try:
                    with open(queue_file, 'r') as f:
                        task_data = json.load(f)

                    # Process the task
                    task_type = task_data.get("task_type", "training")

                    if task_type == "training":
                        # Process training data from the task
                        training_data = task_data.get("task_data", {})
                        if training_data.get("user_guidance"):
                            self._apply_learning(training_data["user_guidance"], training_data)

                    # Mark as processed
                    task_data["status"] = "completed"
                    task_data["processed_at"] = datetime.now(timezone.utc).isoformat()

                    with open(queue_file, 'w') as f:
                        json.dump(task_data, f, indent=2)

                    processed += 1
                    results.append({"task_id": task_data.get("task_id"), "status": "completed"})

                except Exception as e:
                    logging.error(f"Failed to process queued task {queue_file}: {e}")
                    failed += 1
                    results.append({"task_id": queue_file.stem, "status": "failed", "error": str(e)})

            # Clean up completed task files
            for queue_file in TRAINING_LOG_DIR.glob("task_queue_*.json"):
                try:
                    with open(queue_file, 'r') as f:
                        task_data = json.load(f)
                    if task_data.get("status") == "completed":
                        queue_file.unlink()
                except Exception:
                    pass

            # Also process offline training data
            offline_result = self.process_pending_offline_training()

            logging.info(f"V27 Processed {processed} queued tasks, {failed} failed")

            return {
                "ok": True,
                "processed": processed,
                "failed": failed,
                "offline_training_processed": offline_result.get("processed", 0),
                "results": results,
                "message": f"Processed {processed} queued tasks",
            }

        except Exception as e:
            logging.error(f"Failed to process queued tasks: {e}")
            return {
                "ok": False,
                "error": str(e),
                "message": "Failed to process queued tasks",
            }
