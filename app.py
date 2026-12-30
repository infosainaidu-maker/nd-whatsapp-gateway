"""Main entry point for ND WhatsApp Gateway V30 (Naidu Digital).

Every-launch startup security flow (Local Windows source mode):
1. Clean up stale temp runtime directories from previously crashed runs.
2. Prompt owner for private phrase via native masked dialog (NO create/skip/bypass/remember-me).
3. Prompt owner for parent folder via native folder picker ('ND WhatsApp Gateway' vault).
4. Unlock existing encrypted vault or initialize a new one using scrypt + AES-256-GCM.
   - Wrong phrase or damaged vault terminates safely WITHOUT modifying existing vault files.
5. Safely migrate legacy V29 plaintext data into the encrypted vault if present and vault is new.
6. Only AFTER successful unlock, start SQLite, WhatsApp Web worker, HTTP server, and dashboard.
7. On shutdown / lock, close DB & browser, re-encrypt atomically into the vault, zero key buffer,
   and remove temporary runtime files.

Hosted/cloud mode (OPERATING_MODE == 'cloud'):
- Never opens a Windows dialog/folder picker.
- Unlocks server-side encrypted vault strictly from ND_DATA_DIR + ND_VAULT_PASSPHRASE env vars.
"""

from __future__ import annotations

import os
import signal
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path

from config import (
    APP_NAME,
    APP_VERSION,
    AUTO_OPEN_BROWSER,
    BRAND_NAME,
    CLOUD_SNAPSHOT_INTERVAL_SECONDS,
    HOST,
    HOSTED_VAULT_PASSPHRASE,
    LEGACY_V29_DATA_DIR,
    OPERATING_MODE,
    PORT,
    VAULT_FOLDER_NAME,
    configure_runtime_paths,
)
from vault_manager import (
    EncryptedVault,
    VaultCorruptedError,
    VaultError,
    VaultUnlockError,
    cleanup_stale_runtime_dirs,
    load_last_parent_folder,
    pick_vault_parent_folder,
    prompt_private_phrase,
    save_last_parent_folder,
    show_native_error,
)


def _get_local_ip() -> str:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        sock.close()
        return ip
    except Exception:
        return "127.0.0.1"


def _verify_cloud_data_dir(hosted_parent: str) -> tuple[bool, str | None]:
    """Validate hosted data directory exists, is writable, and log mount status."""
    p = Path(hosted_parent)
    try:
        p.mkdir(parents=True, exist_ok=True)
    except Exception as exc:
        return False, f"Hosted data directory '{hosted_parent}' could not be created or accessed: {exc}"
    if not os.access(str(p), os.W_OK):
        return False, f"Hosted data directory '{hosted_parent}' is not writable."
    try:
        if hasattr(os.path, "ismount") and not os.path.ismount(str(p)) and hosted_parent == "/data":
            print(
                "[WARNING] '/data' does not appear to be a separate mounted disk. "
                "Verify Render persistent disk is mounted at '/data' so encrypted vault data survives restarts."
            )
        else:
            print(f"[INFO] Cloud data directory verified: {hosted_parent} (writable).")
    except Exception:
        pass
    return True, None


def _unlock_startup_vault() -> EncryptedVault | None:
    """Execute mandatory V30 startup unlock sequence before ANY service starts."""
    cleanup_stale_runtime_dirs()

    if OPERATING_MODE == "cloud":
        hosted_parent = os.environ.get("ND_DATA_DIR", "").strip()
        hosted_phrase = os.environ.get("ND_VAULT_PASSPHRASE", "") or HOSTED_VAULT_PASSPHRASE
        missing = []
        if not hosted_parent:
            missing.append("ND_DATA_DIR")
        if not hosted_phrase:
            missing.append("ND_VAULT_PASSPHRASE")
        if missing:
            print(f"[ERROR] Cloud mode is missing required environment variable(s): {', '.join(missing)}.")
            if "ND_VAULT_PASSPHRASE" in missing:
                print("[ERROR] Set ND_VAULT_PASSPHRASE in Render Dashboard -> Service -> Environment (use a strong hosted-only secret; do NOT reuse your local phrase).")
            if "ND_DATA_DIR" in missing:
                print("[ERROR] Set ND_DATA_DIR (e.g. /data) in Render Dashboard -> Service -> Environment.")
            return None
        ok_dir, dir_err = _verify_cloud_data_dir(hosted_parent)
        if not ok_dir:
            print(f"[ERROR] {dir_err}")
            return None
        try:
            vault = EncryptedVault.open_or_init(hosted_parent, hosted_phrase, allow_init=True)
            hosted_phrase = ""
            hosted_path = Path(hosted_parent)
            if (hosted_path / "nd_gateway.db").is_file() or ((hosted_path / "wa_session").is_dir() and any((hosted_path / "wa_session").iterdir())):
                try:
                    mig = vault.migrate_legacy_v29(hosted_path, remove_legacy_after_verify=True)
                    if mig.get("migrated"):
                        print(f"[INFO] Migrated legacy cloud V29 data into encrypted vault (db={mig['db_migrated']}, session_files={mig['session_files']}).")
                except Exception as exc:
                    print(f"[WARNING] Legacy cloud V29 migration skipped safely: {exc}")
            print(f"[INFO] Cloud encrypted vault unlocked successfully at {vault.vault_dir}.")
            return vault
        except VaultUnlockError:
            hosted_phrase = ""
            print("[ERROR] Cloud vault unlock failed: ND_VAULT_PASSPHRASE does not match the existing vault. Existing vault was NOT modified or overwritten.")
            return None
        except VaultError as exc:
            hosted_phrase = ""
            print(f"[ERROR] Cloud vault unlock failed: {exc} Existing vault was NOT modified or overwritten.")
            return None

    # Local Windows source mode: Step 1 -> Private Phrase Entry (masked, every launch)
    phrase = prompt_private_phrase()
    if not phrase:
        print("[INFO] Startup canceled.")
        return None

    # Step 2 -> Native Folder Picker (defaults to non-secret last parent folder)
    initial_dir = load_last_parent_folder()
    parent_folder = pick_vault_parent_folder(initial_dir=initial_dir)
    if not parent_folder:
        phrase = ""
        print("[INFO] Folder selection canceled. Startup stopped without creating a data folder.")
        return None

    # Step 3 -> Open existing encrypted vault or initialize new vault
    try:
        vault = EncryptedVault.open_or_init(parent_folder, phrase, allow_init=True)
    except VaultUnlockError:
        show_native_error("Unable to unlock the selected vault. Verify your private phrase and try again. Existing data was not modified.")
        return None
    except VaultCorruptedError as exc:
        show_native_error(str(exc))
        return None
    except Exception:
        show_native_error("Could not open or initialize the vault in the selected folder. Existing data was not modified.")
        return None
    finally:
        # Release reference to literal phrase as soon as key derivation completes
        phrase = ""

    # Persist ONLY non-secret last parent folder path
    save_last_parent_folder(parent_folder)

    # Step 4 -> Safe V29 -> V30 migration (if legacy data exists and vault DB is empty)
    if LEGACY_V29_DATA_DIR.is_dir():
        try:
            mig = vault.migrate_legacy_v29(LEGACY_V29_DATA_DIR, remove_legacy_after_verify=True)
            if mig.get("migrated"):
                print(
                    f"[INFO] Migrated legacy V29 data into encrypted vault "
                    f"(db={mig['db_migrated']}, session_files={mig['session_files']}, "
                    f"purged_tables={mig['purged_tables']})."
                )
        except Exception as exc:
            print(f"[WARNING] Legacy V29 migration skipped safely: {exc}")

    return vault


def main() -> None:
    vault = _unlock_startup_vault()
    if vault is None:
        sys.exit(1)

    # Point runtime paths strictly at unlocked vault temporary working directory
    configure_runtime_paths(vault.runtime_dir)

    # Import services strictly AFTER vault unlock succeeds
    from database import Database
    from server import GatewayContext, create_server
    from whatsapp_service import WhatsAppWebService

    db = Database(vault.db_path)
    if OPERATING_MODE == "cloud":
        try:
            purged = db.purge_expired_cloud_sessions()
            if purged:
                print(f"[INFO] Purged {purged} expired hosted session(s).")
        except Exception:
            pass

    ctx_ref: dict[str, GatewayContext] = {}
    shutdown_event = threading.Event()
    shutdown_lock = threading.Lock()
    cleaned_up = {"done": False}

    def _on_wa_status(old_status: str, new_status: str, meta: dict) -> None:
        c = ctx_ref.get("ctx")
        if c and c.vault_unlocked:
            c.dispatch_webhook_event(
                "connection.status",
                {"previous_status": old_status, "status": new_status, **(meta or {})},
            )

    def _on_wa_incoming(msg: dict) -> None:
        c = ctx_ref.get("ctx")
        if not c or not c.vault_unlocked:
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
        session_dir=vault.wa_session_dir,
        get_setting=db.get_setting,
        set_setting=db.set_settings,
        on_status_change=_on_wa_status,
        on_incoming=_on_wa_incoming,
    )

    server_ref: dict[str, object] = {}

    def _perform_shutdown() -> None:
        with shutdown_lock:
            if cleaned_up["done"]:
                return
            cleaned_up["done"] = True
        print("\n[INFO] Locking and encrypting ND WhatsApp Gateway vault...")
        shutdown_event.set()
        srv = server_ref.get("server")
        if srv is not None:
            try:
                srv.shutdown()
            except Exception:
                pass
        c = ctx_ref.get("ctx")
        if c is not None:
            c.vault_unlocked = False
            if OPERATING_MODE == "cloud":
                # Preserve valid unexpired cloud_sessions across graceful Render deploys/restarts!
                c.clear_memory_cache_only()
            else:
                c.clear_all_memory_sessions()
        try:
            wa.shutdown()
        except Exception:
            pass
        try:
            db.close()
        except Exception:
            pass
        try:
            vault.lock(save=True)
            print("[INFO] Vault encrypted, key cleared from memory, and temp runtime removed.")
        except Exception as exc:
            print(f"[ERROR] Vault save warning during shutdown: {exc}")

    ctx = GatewayContext(db=db, wa=wa, vault=vault, vault_unlocked=True, on_lock=_perform_shutdown)
    ctx_ref["ctx"] = ctx
    server = create_server(HOST, PORT, ctx)
    server_ref["server"] = server

    # Periodic encrypted vault snapshot in hosted cloud mode (protects against sudden OOM/crash)
    if OPERATING_MODE == "cloud":
        def _periodic_cloud_save() -> None:
            while not shutdown_event.wait(CLOUD_SNAPSHOT_INTERVAL_SECONDS):
                if not ctx.vault_unlocked or not vault.unlocked:
                    return
                try:
                    ctx.save_full_cloud_snapshot()
                except Exception as exc:
                    print(f"[WARNING] Periodic encrypted vault snapshot failed: {exc}")
        threading.Thread(target=_periodic_cloud_save, name="ND-Cloud-Vault-Sync", daemon=True).start()

    # Restore previously connected WhatsApp session ONLY after vault unlock
    if (
        db.get_setting("wa_desired_connected", "false").lower() in ("1", "true", "yes")
        and vault.wa_session_dir.is_dir()
        and any(vault.wa_session_dir.iterdir())
    ):
        print("[INFO] Restoring previously connected WhatsApp Web session from unlocked vault...")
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
    is_cloud = OPERATING_MODE == "cloud"
    print(f"  Operating Mode  : {OPERATING_MODE.upper()}")
    print(f"  Vault Security  : AES-256-GCM + scrypt ({'Hosted Env Unlock + Cloud Sign-In' if is_cloud else 'Every-Launch Native Unlock'})")
    print(f"  Vault Folder    : {vault.vault_dir.name} ({VAULT_FOLDER_NAME})")
    print(f"  GitHub Login    : REMOVED")
    print(f"  Trusted Devices : REMOVED")
    print(f"  Meta Cloud API  : NOT REQUIRED")
    print("=" * 64)
    print(
        "  Running in hosted cloud mode. Browser Sign Out keeps the server online."
        if is_cloud
        else "  Press Ctrl+C or click 'Lock & Exit Vault' to lock safely."
    )
    print()

    if AUTO_OPEN_BROWSER and os.environ.get("ND_NO_BROWSER", "").lower() not in ("1", "true"):
        def _open() -> None:
            time.sleep(1.0)
            try:
                webbrowser.open(local_url)
            except Exception:
                pass
        threading.Thread(target=_open, daemon=True).start()

    def _sig_handler(signum=None, frame=None) -> None:
        threading.Thread(target=_perform_shutdown, daemon=True).start()

    try:
        signal.signal(signal.SIGINT, _sig_handler)
        signal.signal(signal.SIGTERM, _sig_handler)
    except Exception:
        pass

    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        _perform_shutdown()
    finally:
        _perform_shutdown()
        try:
            server.server_close()
        except Exception:
            pass
        print("[INFO] Gateway stopped.")


if __name__ == "__main__":
    main()
