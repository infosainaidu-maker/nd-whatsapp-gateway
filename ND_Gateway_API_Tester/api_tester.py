#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ND Gateway API Tester — Standalone Windows testing client for ND WhatsApp Gateway."""

from __future__ import annotations

import base64
import json
import os
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime
from pathlib import Path
from tkinter import (
    END,
    BooleanVar,
    Button,
    Checkbutton,
    Entry,
    Frame,
    Label,
    LabelFrame,
    StringVar,
    Tk,
    filedialog,
    messagebox,
)
import tkinter.scrolledtext as ScrolledText

APP_TITLE = "ND Gateway API Tester"
APP_VERSION = "26.0"
CONFIG_FILE = "tester_config.json"
DEFAULT_BASE_URL = "http://localhost:8787"

SUPPORTED_DOC_EXT = {".pdf", ".docx", ".xlsx", ".csv", ".txt"}
SUPPORTED_IMG_EXT = {".png", ".jpg", ".jpeg"}
ALL_SUPPORTED_EXT = SUPPORTED_DOC_EXT | SUPPORTED_IMG_EXT


def classify_delivery_stage(http_status: int, body: dict) -> tuple[str, str]:
    """Distinguish API transport status from actual WhatsApp send confirmation."""
    if http_status == 0:
        return "CONNECTION_FAILED", "#c62828"
    if http_status in (401, 403):
        return "AUTH_FAILED", "#c62828"
    status = str(body.get("status", "")).lower()
    if http_status == 200 and body.get("ok") is True and status == "sent":
        states = body.get("states") or {}
        if states.get("delivery_confirmed"):
            return "WHATSAPP_DELIVERY_CONFIRMED", "#1b5e20"
        return "WHATSAPP_SEND_CONFIRMED", "#2e7d32"
    if http_status == 202 or status == "sent_unconfirmed":
        return "WHATSAPP_SEND_UNCERTAIN", "#ef6c00"
    if body.get("ok") is True and "connection_status" in body:
        return (
            "API_AUTH_OK (WA Connected)" if body.get("connected") else "API_AUTH_OK (WA Disconnected)",
            "#2e7d32" if body.get("connected") else "#ef6c00",
        )
    if http_status == 200 and body.get("ok") is True:
        return "API_CONNECTION_OK", "#1565c0"
    return f"FAILED ({body.get('error_code') or body.get('error') or http_status})", "#c62828"


class APITesterApp:
    def __init__(self, root: Tk) -> None:
        self.root = root
        self.root.title(f"{APP_TITLE} v{APP_VERSION}")
        self.root.geometry("1180x820")
        self.root.minsize(980, 680)

        self.base_url_var = StringVar(value=DEFAULT_BASE_URL)
        self.api_key_var = StringVar(value="")
        self.recipient_var = StringVar(value="+91")
        self.caption_var = StringVar(value="")
        self.filename_var = StringVar(value="")
        self.file_path_var = StringVar(value="")
        self.test_mode_var = StringVar(value="auto")
        self.show_key_var = BooleanVar(value=False)

        self._build_ui()
        self._load_config()

    def _build_ui(self) -> None:
        main = Frame(self.root)
        main.pack(fill="both", expand=True, padx=10, pady=10)

        # 1. Connection & Auth
        conn = LabelFrame(main, text="1. Gateway Connection & API Key", padx=10, pady=8)
        conn.pack(fill="x", pady=(0, 8))

        r1 = Frame(conn)
        r1.pack(fill="x", pady=2)
        Label(r1, text="Base URL:", width=14, anchor="w").pack(side="left")
        Entry(r1, textvariable=self.base_url_var, width=50).pack(side="left", padx=4)
        Button(r1, text="Test Connection", command=self._test_connection, width=16).pack(side="left", padx=4)
        Button(r1, text="Save Config", command=self._save_config, width=12).pack(side="left", padx=4)
        Button(r1, text="Load Config", command=self._load_config, width=12).pack(side="left", padx=4)

        r2 = Frame(conn)
        r2.pack(fill="x", pady=2)
        Label(r2, text="API Key:", width=14, anchor="w").pack(side="left")
        self.api_key_entry = Entry(r2, textvariable=self.api_key_var, width=50, show="*")
        self.api_key_entry.pack(side="left", padx=4)
        Checkbutton(r2, text="Show Key", variable=self.show_key_var, command=self._toggle_key).pack(side="left", padx=4)
        Label(r2, text="(Never logged or exported)", fg="#666").pack(side="left", padx=8)

        # 2. Message & Attachment
        msg = LabelFrame(main, text="2. Recipient, Caption & Attachment", padx=10, pady=8)
        msg.pack(fill="x", pady=(0, 8))

        r3 = Frame(msg)
        r3.pack(fill="x", pady=2)
        Label(r3, text="Recipient:", width=14, anchor="w").pack(side="left")
        Entry(r3, textvariable=self.recipient_var, width=28).pack(side="left", padx=4)
        Label(r3, text="(International format, e.g. +916300805905)", fg="#666").pack(side="left", padx=6)

        r4 = Frame(msg)
        r4.pack(fill="x", pady=2)
        Label(r4, text="Caption / Text:", width=14, anchor="w").pack(side="left")
        Entry(r4, textvariable=self.caption_var, width=70).pack(side="left", padx=4, fill="x", expand=True)

        r5 = Frame(msg)
        r5.pack(fill="x", pady=2)
        Label(r5, text="Attachment File:", width=14, anchor="w").pack(side="left")
        Entry(r5, textvariable=self.file_path_var, width=56).pack(side="left", padx=4, fill="x", expand=True)
        Button(r5, text="Pick File...", command=self._browse_file, width=12).pack(side="left", padx=4)
        Button(r5, text="Clear File", command=self._clear_file, width=10).pack(side="left", padx=2)

        # 3. Test Actions
        actions = LabelFrame(main, text="3. Run API Tests", padx=10, pady=8)
        actions.pack(fill="x", pady=(0, 8))

        Button(actions, text="Send Test (Auto)", command=self._send_auto, width=16, bg="#e8f5e9").pack(side="left", padx=4)
        Button(actions, text="Test Text", command=self._send_text, width=12).pack(side="left", padx=4)
        Button(actions, text="Test PDF", command=lambda: self._send_typed({".pdf"}, "PDF"), width=12).pack(side="left", padx=4)
        Button(actions, text="Test Image", command=lambda: self._send_typed(SUPPORTED_IMG_EXT, "Image"), width=12).pack(side="left", padx=4)
        Button(actions, text="Test Doc (DOCX/XLSX/CSV/TXT)", command=lambda: self._send_typed({".docx", ".xlsx", ".csv", ".txt"}, "Document"), width=26).pack(side="left", padx=4)
        Button(actions, text="Export Report", command=self._export_report, width=13).pack(side="right", padx=4)
        Button(actions, text="Clear Logs", command=self._clear_logs, width=11).pack(side="right", padx=4)

        # 4. Request / Response / Stage
        resp = LabelFrame(main, text="4. Request, Response & Delivery Verification", padx=10, pady=8)
        resp.pack(fill="both", expand=True, pady=(0, 8))

        status_bar = Frame(resp)
        status_bar.pack(fill="x", pady=(0, 6))
        Label(status_bar, text="HTTP Status:").pack(side="left")
        self.http_label = Label(status_bar, text="—", font=("Segoe UI", 10, "bold"))
        self.http_label.pack(side="left", padx=(4, 16))
        Label(status_bar, text="Verification Stage:").pack(side="left")
        self.stage_label = Label(status_bar, text="IDLE", font=("Segoe UI", 10, "bold"), fg="#555")
        self.stage_label.pack(side="left", padx=(4, 16))
        Label(status_bar, text="Error:").pack(side="left")
        self.err_label = Label(status_bar, text="None", fg="#666")
        self.err_label.pack(side="left", padx=4)

        panes = Frame(resp)
        panes.pack(fill="both", expand=True)
        left = Frame(panes)
        left.pack(side="left", fill="both", expand=True, padx=(0, 6))
        Label(left, text="Request Details:").pack(anchor="w")
        self.request_box = ScrolledText.ScrolledText(left, height=10, wrap="word", font=("Consolas", 9))
        self.request_box.pack(fill="both", expand=True)

        right = Frame(panes)
        right.pack(side="right", fill="both", expand=True, padx=(6, 0))
        Label(right, text="Response JSON:").pack(anchor="w")
        self.response_box = ScrolledText.ScrolledText(right, height=10, wrap="word", font=("Consolas", 9), bg="#f7fbff")
        self.response_box.pack(fill="both", expand=True)

        # 5. Timestamped Logs
        logf = LabelFrame(main, text="5. Timestamped Logs", padx=10, pady=8)
        logf.pack(fill="both", expand=True)
        self.log_box = ScrolledText.ScrolledText(logf, height=7, wrap="word", font=("Consolas", 9), bg="#1e1e1e", fg="#d4d4d4")
        self.log_box.pack(fill="both", expand=True)

    def _toggle_key(self) -> None:
        self.api_key_entry.config(show="" if self.show_key_var.get() else "*")

    def _log(self, msg: str, level: str = "INFO") -> None:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        # Redact API key if accidentally present in a message
        key = self.api_key_var.get().strip()
        if key and key in msg:
            msg = msg.replace(key, "<REDACTED_API_KEY>")
        self.log_box.config(state="normal")
        self.log_box.insert(END, f"[{ts}] [{level}] {msg}\n")
        self.log_box.see(END)
        self.log_box.config(state="disabled")

    def _clear_logs(self) -> None:
        self.log_box.config(state="normal")
        self.log_box.delete("1.0", END)
        self.log_box.config(state="disabled")

    def _clear_file(self) -> None:
        self.file_path_var.set("")
        self.filename_var.set("")

    def _browse_file(self) -> None:
        path = filedialog.askopenfilename(
            title="Select attachment",
            filetypes=[
                ("Supported files", "*.pdf *.png *.jpg *.jpeg *.docx *.xlsx *.csv *.txt"),
                ("All files", "*.*"),
            ],
        )
        if path:
            self.file_path_var.set(path)
            self.filename_var.set(Path(path).name)
            self._log(f"Selected file: {path}")

    def _show_result(self, http_code: int, body: dict, elapsed: float, req_text: str) -> None:
        stage, color = classify_delivery_stage(http_code, body)
        self.http_label.config(text=f"HTTP {http_code} ({elapsed:.2f}s)" if http_code else f"ERR ({elapsed:.2f}s)", fg=color)
        self.stage_label.config(text=stage, fg=color)
        err_txt = body.get("message") if not body.get("ok") else "None"
        self.err_label.config(text=str(err_txt or "None")[:120], fg=color if not body.get("ok") else "#2e7d32")

        self.request_box.config(state="normal")
        self.request_box.delete("1.0", END)
        self.request_box.insert(END, req_text)
        self.request_box.config(state="disabled")

        self.response_box.config(state="normal")
        self.response_box.delete("1.0", END)
        self.response_box.insert(END, json.dumps(body, indent=2, ensure_ascii=False))
        self.response_box.config(state="disabled")

    def _api_call(self, method: str, path: str, payload: dict | None = None, timeout: int = 120, require_key: bool = True) -> tuple[int, dict]:
        base = self.base_url_var.get().strip().rstrip("/")
        key = self.api_key_var.get().strip()
        url = f"{base}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if require_key and key:
            req.add_header("Authorization", f"Bearer {key}")
            req.add_header("Idempotency-Key", str(uuid.uuid4()))

        # Redact file_base64 in request viewer for readability
        display_payload = dict(payload or {})
        if "file_base64" in display_payload:
            display_payload["file_base64"] = f"<base64 {len(str(display_payload['file_base64']))} chars>"
        req_text = f"{method} {url}\nAuthorization: {'Bearer <REDACTED>' if require_key else 'None'}\n\n{json.dumps(display_payload, indent=2, ensure_ascii=False)}"

        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                body = json.loads(raw) if raw else {}
                elapsed = time.monotonic() - t0
                self.root.after(0, lambda: self._show_result(resp.status, body, elapsed, req_text))
                stage, _ = classify_delivery_stage(resp.status, body)
                self.root.after(0, lambda: self._log(f"{method} {path} -> HTTP {resp.status} [{stage}]", "OK"))
                return resp.status, body
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace")
            try:
                body = json.loads(raw)
            except Exception:
                body = {"ok": False, "error": "http_error", "message": raw}
            elapsed = time.monotonic() - t0
            self.root.after(0, lambda: self._show_result(e.code, body, elapsed, req_text))
            stage, _ = classify_delivery_stage(e.code, body)
            self.root.after(0, lambda: self._log(f"{method} {path} -> HTTP {e.code} [{stage}]: {body.get('message', '')}", "ERROR"))
            return e.code, body
        except Exception as e:
            elapsed = time.monotonic() - t0
            body = {"ok": False, "error": "network_error", "message": str(e)}
            self.root.after(0, lambda: self._show_result(0, body, elapsed, req_text))
            self.root.after(0, lambda: self._log(f"{method} {path} -> Network error: {e}", "ERROR"))
            return 0, body

    def _test_connection(self) -> None:
        base = self.base_url_var.get().strip().rstrip("/")
        if not base:
            messagebox.showerror(APP_TITLE, "Base URL is required.")
            return

        def _worker() -> None:
            code, health = self._api_call("GET", "/api/health", require_key=False, timeout=10)
            if code == 200 and health.get("ok") and self.api_key_var.get().strip():
                self._api_call("GET", "/api/v1/account/status", require_key=True, timeout=10)

        threading.Thread(target=_worker, daemon=True).start()

    def _validate_send_inputs(self) -> tuple[str, str] | None:
        base = self.base_url_var.get().strip().rstrip("/")
        key = self.api_key_var.get().strip()
        to = self.recipient_var.get().strip()
        if not base or not key:
            messagebox.showerror(APP_TITLE, "Base URL and API Key are required.")
            return None
        if not to.startswith("+") or not to[1:].isdigit() or len(to[1:]) < 7:
            messagebox.showerror(APP_TITLE, "Recipient must be in international format (e.g. +916300805905).")
            return None
        return base, to

    def _send_auto(self) -> None:
        if self.file_path_var.get().strip():
            self._send_attachment()
        else:
            self._send_text()

    def _send_text(self) -> None:
        res = self._validate_send_inputs()
        if not res:
            return
        _, to = res
        msg = self.caption_var.get().strip()
        if not msg:
            messagebox.showerror(APP_TITLE, "Enter message text in the Caption / Text field.")
            return
        payload = {"to": to, "message": msg}
        threading.Thread(target=lambda: self._api_call("POST", "/api/v1/messages/send", payload), daemon=True).start()

    def _send_typed(self, allowed_exts: set[str], label: str) -> None:
        path = self.file_path_var.get().strip()
        if not path:
            self._browse_file()
            path = self.file_path_var.get().strip()
        if not path:
            return
        ext = Path(path).suffix.lower()
        if ext not in allowed_exts:
            messagebox.showerror(APP_TITLE, f"Selected file '{Path(path).name}' is not a {label} ({', '.join(sorted(allowed_exts))}).")
            return
        self._send_attachment()

    def _send_attachment(self) -> None:
        res = self._validate_send_inputs()
        if not res:
            return
        _, to = res
        path = self.file_path_var.get().strip()
        if not path or not os.path.isfile(path):
            messagebox.showerror(APP_TITLE, "Select a valid attachment file first.")
            return
        filename = Path(path).name
        try:
            data = Path(path).read_bytes()
        except Exception as e:
            messagebox.showerror(APP_TITLE, f"Failed to read file: {e}")
            return
        if len(data) > 16 * 1024 * 1024:
            messagebox.showerror(APP_TITLE, "File exceeds 16 MB limit.")
            return
        payload = {
            "to": to,
            "filename": filename,
            "caption": self.caption_var.get().strip(),
            "file_base64": base64.b64encode(data).decode("ascii"),
        }
        self._log(f"Sending attachment '{filename}' ({len(data)} bytes)...")
        threading.Thread(target=lambda: self._api_call("POST", "/api/v1/documents/send", payload, timeout=180), daemon=True).start()

    def _config_path(self) -> Path:
        return Path(__file__).resolve().parent / CONFIG_FILE

    def _save_config(self) -> None:
        try:
            cfg = {
                "base_url": self.base_url_var.get().strip(),
                "recipient": self.recipient_var.get().strip(),
                "saved_at": datetime.now().isoformat(timespec="seconds"),
            }
            self._config_path().write_text(json.dumps(cfg, indent=2), encoding="utf-8")
            self._log("Saved local configuration (API key intentionally excluded).")
        except Exception as e:
            self._log(f"Failed to save config: {e}", "ERROR")

    def _load_config(self) -> None:
        p = self._config_path()
        if not p.is_file():
            return
        try:
            cfg = json.loads(p.read_text(encoding="utf-8"))
            if cfg.get("base_url"):
                self.base_url_var.set(cfg["base_url"])
            if cfg.get("recipient"):
                self.recipient_var.set(cfg["recipient"])
            self._log("Loaded local configuration.")
        except Exception as e:
            self._log(f"Failed to load config: {e}", "ERROR")

    def _export_report(self) -> None:
        content = self.log_box.get("1.0", END).strip()
        if not content:
            messagebox.showinfo(APP_TITLE, "No logs to export.")
            return
        fpath = filedialog.asksaveasfilename(
            title="Export Test Report",
            defaultextension=".txt",
            filetypes=[("Text Report", "*.txt"), ("All files", "*.*")],
            initialfile=f"nd_gateway_test_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
        )
        if not fpath:
            return
        header = (
            f"{APP_TITLE} v{APP_VERSION} — Test Report\n"
            f"Generated: {datetime.now().isoformat(timespec='seconds')}\n"
            f"Base URL : {self.base_url_var.get().strip()}\n"
            f"API Key  : <REDACTED>\n"
            + "=" * 64 + "\n\n"
        )
        Path(fpath).write_text(header + content + "\n", encoding="utf-8")
        self._log(f"Exported test report to {fpath}", "OK")


def main() -> None:
    root = Tk()
    app = APITesterApp(root)
    app._log("ND Gateway API Tester v26 ready.")
    root.mainloop()


if __name__ == "__main__":
    main()
