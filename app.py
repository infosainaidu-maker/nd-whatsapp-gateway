"""Main entry point for ND WhatsApp Gateway (Naidu Digital)."""

from __future__ import annotations

import os
import signal
import socket
import sys
import threading
import time
import webbrowser

from config import (
    APP_NAME,
    APP_VERSION,
    AUTO_OPEN_BROWSER,
    BRAND_NAME,
    DB_PATH,
    DEVICE_UNLOCK_ENABLED,
    HOST,
    OPERATING_MODE,
    PORT,
    WA_SESSION_DIR,
)
from database import Database
from security import hash_password
from server import GatewayContext, create_server
from whatsapp_service import WhatsAppWebService


def _get_local_ip() -> str:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        sock.close()
        return ip
    except Exception:
        return "127.0.0.1"


def main() -> None:
    db = Database(DB_PATH)

    # Optional env-based admin bootstrap (never hardcoded)
    env_user = os.environ.get("ND_ADMIN_USER", "").strip()
    env_pass = os.environ.get("ND_ADMIN_PASS", "")
    if not db.has_admin() and env_user and len(env_pass) >= 8:
        db.create_admin(env_user, os.environ.get("ND_ADMIN_NAME", "Administrator"), hash_password(env_pass))
        print(f"[INFO] Initialized admin account '{env_user}' from environment.")

    ctx_ref: dict[str, GatewayContext] = {}

    def _on_wa_status(old_status: str, new_status: str, meta: dict) -> None:
        c = ctx_ref.get("ctx")
        if c:
            c.dispatch_webhook_event(
                "connection.status",
                {"previous_status": old_status, "status": new_status, **(meta or {})},
            )

    def _on_wa_incoming(msg: dict) -> None:
        c = ctx_ref.get("ctx")
        if not c:
            return
        contact = str(msg.get("contact_name") or "").strip()
        phone = str(msg.get("phone") or "").strip() or contact
        body = str(msg.get("body") or "").strip()
        if not body:
            return
        msg_id = str(msg.get("wa_message_id") or "").strip() or None
        _, is_new = c.db.upsert_inbox_message(
            wa_message_id=msg_id,
            direction="in",
            contact_name=contact,
            phone=phone,
            body=body,
            status="received",
            event_ts=msg.get("event_ts"),
        )
        if is_new:
            c.dispatch_webhook_event(
                "message.incoming",
                {
                    "wa_message_id": msg_id,
                    "contact_name": contact,
                    "from": phone,
                    "body": body,
                    "event_ts": msg.get("event_ts"),
                },
            )

    wa = WhatsAppWebService(
        session_dir=WA_SESSION_DIR,
        get_setting=db.get_setting,
        set_setting=db.set_settings,
        on_status_change=_on_wa_status,
        on_incoming=_on_wa_incoming,
    )
    ctx = GatewayContext(db=db, wa=wa)
    ctx_ref["ctx"] = ctx
    server = create_server(HOST, PORT, ctx)

    # Auto-resume persistent WhatsApp session if user had left it connected
    if db.get_setting("wa_desired_connected", "false").lower() in ("1", "true", "yes") and any(WA_SESSION_DIR.iterdir()):
        print("[INFO] Restoring previously connected WhatsApp Web session in background...")
        threading.Thread(target=wa.connect, daemon=True).start()

    local_url = f"http://localhost:{PORT}"
    lan_ip = _get_local_ip()
    lan_url = f"http://{lan_ip}:{PORT}"

    print("=" * 64)
    print(f"  {APP_NAME}  |  {BRAND_NAME}  (v{APP_VERSION})")
    print("=" * 64)
    print(f"  Local Dashboard : {local_url}")
    print(f"  LAN / Mobile    : {lan_url}")
    print(f"  API Base URL    : {local_url}/api/v1")
    print(f"  Operating Mode  : {OPERATING_MODE.upper()}")
    print(f"  Access-Code Gate: {'CONFIGURED' if (DEVICE_UNLOCK_ENABLED or db.has_any_access_code(active_only=False)) else 'FIRST-RUN SETUP READY'}")
    print(f"  GitHub Login    : REMOVED (not required in V29)")
    print(f"  Database Path   : {DB_PATH}")
    print(f"  WA Session Dir  : {WA_SESSION_DIR}")
    print(f"  Meta Cloud API  : NOT REQUIRED")
    print("=" * 64)
    print("  Press Ctrl+C to stop the gateway cleanly.")
    print()

    if AUTO_OPEN_BROWSER and os.environ.get("ND_NO_BROWSER", "").lower() not in ("1", "true"):
        def _open() -> None:
            time.sleep(1.0)
            try:
                webbrowser.open(local_url)
            except Exception:
                pass
        threading.Thread(target=_open, daemon=True).start()

    def _shutdown(signum=None, frame=None) -> None:
        print("\n[INFO] Shutting down ND WhatsApp Gateway...")
        threading.Thread(target=server.shutdown, daemon=True).start()
        wa.shutdown()

    try:
        signal.signal(signal.SIGINT, _shutdown)
        signal.signal(signal.SIGTERM, _shutdown)
    except Exception:
        pass

    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        _shutdown()
    finally:
        wa.shutdown()
        server.server_close()
        print("[INFO] Gateway stopped.")


if __name__ == "__main__":
    main()
