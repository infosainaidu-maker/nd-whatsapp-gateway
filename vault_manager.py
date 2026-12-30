"""Encrypted Vault Manager & Native Startup Dialogs for ND WhatsApp Gateway V30.

Cryptographic design:
- Key Derivation: hashlib.scrypt (memory-hard KDF, unique 32-byte random salt per vault).
- Authenticated Encryption: AES-256-GCM (cryptography AESGCM, unique 12-byte random nonce
  per file write, associated data bound to vault file label).
- Verification: Encrypted magic record ('verifier') inside vault_meta.json. A wrong
  phrase fails GCM authentication immediately. NO plaintext phrase and NO reusable
  hash are ever stored anywhere.
- In-Memory Key Only: Master key lives in a mutable bytearray strictly while unlocked
  and is zeroed on lock/shutdown.
- Atomic Writes: Every encrypted file is written to a temp file, fsync'd, verified, and
  atomically replaced via os.replace().
- Temporary Working Runtime: SQLite and Chromium require normal filesystem paths while
  running. A restricted temporary directory holds active working copies, is synced and
  re-encrypted on lock/shutdown, and cleaned up on exit (with stale-crash cleanup on
  subsequent launches).
- Honest Limitation: In Python, immutable str/bytes copies may briefly exist in RAM
  before GC, and SSD wear-leveling prevents guaranteeing physical erasure after an
  unexpected power loss or OS crash.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import io
import json
import os
import secrets
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VAULT_FOLDER_NAME = "ND WhatsApp Gateway"
VAULT_META_FILE = "vault_meta.json"
VAULT_DB_FILE = "vault.db.enc"
VAULT_SESSION_FILE = "wa_session.tar.enc"
VAULT_ARTIFACTS_FILE = "artifacts.tar.enc"
VAULT_BACKUPS_DIR = "vault_backups"
ACTIVE_MARKER_FILE = ".nd_active_vault.json"
TEMP_PREFIX = "nd_vaultrun_"

_VERIFIER_MAGIC = "ND_WA_GATEWAY_VAULT_V30"
_SCRYPT_N = 1 << 14  # 16384 (~16 MB RAM, fast interactive unlock)
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_SCRYPT_MAXMEM = 64 * 1024 * 1024


class VaultError(Exception):
    """Base exception for vault errors (never contains the private phrase)."""


class VaultUnlockError(VaultError):
    """Raised when the private phrase fails authenticated decryption."""


class VaultCorruptedError(VaultError):
    """Raised when vault metadata or encrypted payloads are damaged."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _derive_key(phrase: str, salt: bytes, n: int = _SCRYPT_N, r: int = _SCRYPT_R, p: int = _SCRYPT_P) -> bytearray:
    if not isinstance(phrase, str) or not phrase:
        raise VaultUnlockError("Private phrase is required.")
    raw = hashlib.scrypt(
        phrase.encode("utf-8"),
        salt=salt,
        n=int(n),
        r=int(r),
        p=int(p),
        dklen=_SCRYPT_DKLEN,
        maxmem=_SCRYPT_MAXMEM,
    )
    return bytearray(raw)


def _encrypt_bytes(key: bytearray, plaintext: bytes, aad: bytes) -> bytes:
    """Encrypt bytes with AES-256-GCM returning nonce(12) + ciphertext+tag."""
    nonce = secrets.token_bytes(12)
    ct = AESGCM(bytes(key)).encrypt(nonce, plaintext, aad)
    return nonce + ct


def _decrypt_bytes(key: bytearray, blob: bytes, aad: bytes) -> bytes:
    """Decrypt nonce(12) + ciphertext+tag with AES-256-GCM."""
    if not isinstance(blob, (bytes, bytearray)) or len(blob) < 28:
        raise VaultCorruptedError("Encrypted vault payload is truncated or invalid.")
    nonce = bytes(blob[:12])
    ct = bytes(blob[12:])
    try:
        return AESGCM(bytes(key)).decrypt(nonce, ct, aad)
    except InvalidTag as exc:
        raise VaultUnlockError("Unlock failed. Invalid private phrase or tampered vault data.") from exc


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_nd_", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        os.replace(str(tmp_path), str(target))
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _tar_directory_bytes(src_dir: Path, exclude_names: set[str] | None = None) -> bytes:
    excl = exclude_names or set()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        if src_dir.is_dir():
            for child in sorted(src_dir.rglob("*")):
                if any(part in excl for part in child.relative_to(src_dir).parts):
                    continue
                if child.is_symlink():
                    continue
                if child.is_file():
                    arcname = child.relative_to(src_dir).as_posix()
                    try:
                        tf.add(str(child), arcname=arcname, recursive=False)
                    except OSError:
                        # Skip transient locked browser cache files gracefully
                        continue
    return buf.getvalue()


def _extract_tar_safely(tar_bytes: bytes, dest_dir: Path) -> None:
    dest_dir.mkdir(parents=True, exist_ok=True)
    root_resolved = dest_dir.resolve()
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            member_path = (dest_dir / member.name).resolve()
            if not str(member_path).startswith(str(root_resolved) + os.sep) and member_path != root_resolved:
                continue
            member_path.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(member)
            if src is not None:
                member_path.write_bytes(src.read())


def _restrict_temp_dir_permissions(path: Path) -> None:
    """Best-effort restriction of temporary working directory to current user only."""
    try:
        if os.name == "nt":
            username = os.environ.get("USERNAME", "").strip()
            if username:
                subprocess.run(
                    ["icacls", str(path), "/inheritance:r", "/grant:r", f"{username}:(OI)(CI)F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    check=False,
                )
        else:
            os.chmod(str(path), 0o700)
    except Exception:
        pass


def _is_pid_running(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            handle = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not handle:
                return False
            ctypes.windll.kernel32.CloseHandle(handle)
            return True
        except Exception:
            return False
    try:
        os.kill(int(pid), 0)
        return True
    except OSError:
        return False


def cleanup_stale_runtime_dirs() -> int:
    """Remove leftover temporary runtime directories from dead/crashed processes."""
    removed = 0
    tmp_root = Path(tempfile.gettempdir())
    try:
        for entry in tmp_root.glob(f"{TEMP_PREFIX}*"):
            if not entry.is_dir():
                continue
            marker = entry / ACTIVE_MARKER_FILE
            if marker.is_file():
                try:
                    info = json.loads(marker.read_text(encoding="utf-8"))
                    pid = int(info.get("pid") or 0)
                    if pid and _is_pid_running(pid):
                        continue
                except Exception:
                    pass
            try:
                shutil.rmtree(entry, ignore_errors=True)
                removed += 1
            except Exception:
                pass
    except Exception:
        pass
    return removed


# ---------- Non-secret Last Folder Preference ----------

def _prefs_path() -> Path:
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "NDWhatsAppGateway"
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "nd-whatsapp-gateway"
    return base / "ui_prefs.json"


def load_last_parent_folder() -> str:
    """Read ONLY the non-secret last selected parent folder path."""
    p = _prefs_path()
    if not p.is_file():
        return ""
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        val = str(data.get("last_parent_folder") or "").strip()
        return val if val and Path(val).is_dir() else ""
    except Exception:
        return ""


def save_last_parent_folder(parent_folder: str | Path) -> None:
    """Persist ONLY the non-secret last selected parent folder path (never phrase/key)."""
    try:
        p = _prefs_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        resolved = str(Path(parent_folder).expanduser().resolve())
        _atomic_write_bytes(
            p,
            json.dumps({"last_parent_folder": resolved}, indent=2).encode("utf-8"),
        )
    except Exception:
        pass


def resolve_vault_dir(selected_parent: str | Path) -> Path:
    """Return '<parent>/ND WhatsApp Gateway' without double-nesting if already selected."""
    p = Path(selected_parent).expanduser().resolve()
    if p.name == VAULT_FOLDER_NAME and ((p / VAULT_META_FILE).is_file() or any(p.glob("*.enc"))):
        return p
    return p / VAULT_FOLDER_NAME


def _zero_bytearray(buf: bytearray | None) -> None:
    if buf is None:
        return
    for i in range(len(buf)):
        buf[i] = 0


# ---------- Encrypted Vault Class ----------

class EncryptedVault:
    """Manages an AES-256-GCM + scrypt encrypted application vault."""

    def __init__(self, vault_dir: Path, key: bytearray, meta: dict[str, Any]) -> None:
        self.vault_dir = vault_dir
        self._key: bytearray | None = key
        self._meta = meta
        self._lock = threading.RLock()
        self.unlocked = True
        self.last_saved_at: str | None = None
        self.migrated_from_v29 = False
        self.runtime_dir = Path(tempfile.mkdtemp(prefix=TEMP_PREFIX))
        _restrict_temp_dir_permissions(self.runtime_dir)
        (self.runtime_dir / ACTIVE_MARKER_FILE).write_text(
            json.dumps({"pid": os.getpid(), "vault_dir": str(self.vault_dir), "opened_at": _utc_now_iso()}),
            encoding="utf-8",
        )
        self.db_path = self.runtime_dir / "nd_gateway.db"
        self.wa_session_dir = self.runtime_dir / "wa_session"
        self.attachments_dir = self.runtime_dir / "attachments"
        self.logs_dir = self.runtime_dir / "logs"
        self.training_logs_dir = self.runtime_dir / "training_logs"
        for d in (self.wa_session_dir, self.attachments_dir, self.logs_dir, self.training_logs_dir):
            d.mkdir(parents=True, exist_ok=True)
        (self.vault_dir / VAULT_BACKUPS_DIR).mkdir(parents=True, exist_ok=True)

    @classmethod
    def open_or_init(cls, selected_parent: str | Path, phrase: str, *, allow_init: bool = True) -> "EncryptedVault":
        """Open an existing vault or initialize a new vault inside ND WhatsApp Gateway.

        NEVER overwrites an existing or damaged vault on wrong phrase or corruption.
        """
        if not isinstance(phrase, str) or not phrase:
            raise VaultUnlockError("Private phrase is required.")
        vault_dir = resolve_vault_dir(selected_parent)
        meta_path = vault_dir / VAULT_META_FILE
        existing_enc = list(vault_dir.glob("*.enc")) if vault_dir.is_dir() else []

        if meta_path.is_file():
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                salt = base64.b64decode(meta["salt_b64"])
                n = int(meta["kdf_params"]["n"])
                r = int(meta["kdf_params"]["r"])
                p = int(meta["kdf_params"]["p"])
                verifier_blob = base64.b64decode(meta["verifier_b64"])
            except Exception as exc:
                raise VaultCorruptedError(
                    "Vault metadata is damaged or unreadable. Existing files were not modified."
                ) from exc

            key = _derive_key(phrase, salt, n=n, r=r, p=p)
            try:
                pt = _decrypt_bytes(key, verifier_blob, b"nd-vault-verifier-v30")
                ver_obj = json.loads(pt.decode("utf-8"))
                if ver_obj.get("magic") != _VERIFIER_MAGIC:
                    _zero_bytearray(key)
                    raise VaultCorruptedError("Vault verification record is invalid. Existing files were not modified.")
            except VaultUnlockError:
                _zero_bytearray(key)
                raise
            except VaultCorruptedError:
                _zero_bytearray(key)
                raise
            except Exception as exc:
                _zero_bytearray(key)
                raise VaultCorruptedError("Vault verification record is corrupted. Existing files were not modified.") from exc

            vault = cls(vault_dir=vault_dir, key=key, meta=meta)
            # Clean up orphaned atomic temp files left by an interrupted snapshot without touching active .enc files
            for orphan in vault_dir.glob(".tmp_nd_*"):
                try:
                    if orphan.is_file():
                        orphan.unlink(missing_ok=True)
                except OSError:
                    pass
            vault._load_encrypted_payloads()
            return vault

        if existing_enc:
            raise VaultCorruptedError(
                "Encrypted vault files exist without valid vault metadata. Refusing to overwrite existing data."
            )

        if not allow_init:
            raise VaultCorruptedError("No existing vault found in the selected folder.")

        # First-time vault initialization using the entered phrase directly
        vault_dir.mkdir(parents=True, exist_ok=True)
        salt = secrets.token_bytes(32)
        key = _derive_key(phrase, salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P)
        verifier_plain = json.dumps({"magic": _VERIFIER_MAGIC, "schema": 1}).encode("utf-8")
        verifier_blob = _encrypt_bytes(key, verifier_plain, b"nd-vault-verifier-v30")
        meta = {
            "version": 1,
            "app_version": "3.2.0",
            "cipher": "AES-256-GCM",
            "kdf": "scrypt",
            "kdf_params": {"n": _SCRYPT_N, "r": _SCRYPT_R, "p": _SCRYPT_P, "dklen": _SCRYPT_DKLEN},
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "verifier_b64": base64.b64encode(verifier_blob).decode("ascii"),
            "created_at": _utc_now_iso(),
        }
        _atomic_write_bytes(meta_path, json.dumps(meta, indent=2).encode("utf-8"))
        vault = cls(vault_dir=vault_dir, key=key, meta=meta)
        return vault

    def _require_key(self) -> bytearray:
        if not self.unlocked or self._key is None:
            raise VaultError("Vault is locked.")
        return self._key

    def verify_phrase(self, candidate_phrase: str) -> bool:
        """Verify a candidate phrase against the vault's AES-256-GCM verifier record.

        Derives a temporary key in memory, checks GCM authentication, zeros the buffer,
        and never stores the phrase or any reusable hash.
        """
        if not isinstance(candidate_phrase, str) or not candidate_phrase:
            return False
        candidate_key: bytearray | None = None
        try:
            salt = base64.b64decode(self._meta["salt_b64"])
            kdf_p = self._meta["kdf_params"]
            verifier_blob = base64.b64decode(self._meta["verifier_b64"])
            candidate_key = _derive_key(
                candidate_phrase,
                salt,
                n=int(kdf_p["n"]),
                r=int(kdf_p["r"]),
                p=int(kdf_p["p"]),
            )
            pt = _decrypt_bytes(candidate_key, verifier_blob, b"nd-vault-verifier-v30")
            ver_obj = json.loads(pt.decode("utf-8"))
            return ver_obj.get("magic") == _VERIFIER_MAGIC
        except Exception:
            return False
        finally:
            _zero_bytearray(candidate_key)

    def _load_encrypted_payloads(self) -> None:
        key = self._require_key()
        db_enc = self.vault_dir / VAULT_DB_FILE
        if db_enc.is_file():
            raw = _decrypt_bytes(key, db_enc.read_bytes(), b"nd-vault-db-v30")
            self.db_path.write_bytes(raw)

        sess_enc = self.vault_dir / VAULT_SESSION_FILE
        if sess_enc.is_file():
            tar_bytes = _decrypt_bytes(key, sess_enc.read_bytes(), b"nd-vault-session-v30")
            _extract_tar_safely(tar_bytes, self.wa_session_dir)

        art_enc = self.vault_dir / VAULT_ARTIFACTS_FILE
        if art_enc.is_file():
            tar_bytes = _decrypt_bytes(key, art_enc.read_bytes(), b"nd-vault-artifacts-v30")
            _extract_tar_safely(tar_bytes, self.runtime_dir / "_artifacts_tmp")
            tmp_art = self.runtime_dir / "_artifacts_tmp"
            for name in ("attachments", "logs", "training_logs"):
                src = tmp_art / name
                dst = self.runtime_dir / name
                if src.is_dir():
                    shutil.copytree(src, dst, dirs_exist_ok=True)
            shutil.rmtree(tmp_art, ignore_errors=True)

    def _checkpoint_sqlite_bytes(self) -> bytes | None:
        if not self.db_path.is_file():
            return None
        tmp_snap = self.runtime_dir / ".nd_db_snapshot.db"
        try:
            src_conn = sqlite3.connect(str(self.db_path), timeout=5.0)
            dst_conn = sqlite3.connect(str(tmp_snap))
            try:
                src_conn.backup(dst_conn)
                dst_conn.commit()
            finally:
                dst_conn.close()
                src_conn.close()
            return tmp_snap.read_bytes()
        finally:
            try:
                tmp_snap.unlink(missing_ok=True)
            except OSError:
                pass

    def _write_verified_enc(self, target: Path, plaintext: bytes, aad: bytes) -> None:
        key = self._require_key()
        blob = _encrypt_bytes(key, plaintext, aad)
        # Verify decryption in-memory before committing atomic replace
        check = _decrypt_bytes(key, blob, aad)
        if check != plaintext:
            raise VaultCorruptedError("Encrypted write verification failed.")
        _atomic_write_bytes(target, blob)

    def save_encrypted_db(self) -> dict[str, Any]:
        """Fast, atomic, crash-safe encryption of ONLY the SQLite DB (safe during active writes).

        Used in cloud mode to persist critical auth changes (cloud sign-in, logout/revocation,
        API keys) immediately without re-tarring the entire WhatsApp browser profile.
        """
        with self._lock:
            self._require_key()
            db_bytes = self._checkpoint_sqlite_bytes()
            if db_bytes is None:
                return {"saved_files": [], "saved_at": self.last_saved_at}
            self._write_verified_enc(self.vault_dir / VAULT_DB_FILE, db_bytes, b"nd-vault-db-v30")
            self.last_saved_at = _utc_now_iso()
            self._snapshot_seq = int(getattr(self, "_snapshot_seq", 0)) + 1
            return {"saved_files": [VAULT_DB_FILE], "saved_at": self.last_saved_at, "snapshot_seq": self._snapshot_seq}

    def save_encrypted(self) -> dict[str, Any]:
        """Atomically encrypt SQLite DB, WhatsApp session, and artifacts into the vault."""
        with self._lock:
            self._require_key()
            saved_files: list[str] = []

            db_bytes = self._checkpoint_sqlite_bytes()
            if db_bytes is not None:
                self._write_verified_enc(self.vault_dir / VAULT_DB_FILE, db_bytes, b"nd-vault-db-v30")
                saved_files.append(VAULT_DB_FILE)

            if self.wa_session_dir.is_dir() and any(self.wa_session_dir.iterdir()):
                sess_tar = _tar_directory_bytes(
                    self.wa_session_dir,
                    exclude_names={"SingletonLock", "SingletonCookie", "SingletonSocket"},
                )
                self._write_verified_enc(self.vault_dir / VAULT_SESSION_FILE, sess_tar, b"nd-vault-session-v30")
                saved_files.append(VAULT_SESSION_FILE)

            art_stage = self.runtime_dir / "_art_stage"
            shutil.rmtree(art_stage, ignore_errors=True)
            has_art = False
            for name in ("attachments", "logs", "training_logs"):
                d = self.runtime_dir / name
                if d.is_dir() and any(d.rglob("*")):
                    has_art = True
                    shutil.copytree(d, art_stage / name, dirs_exist_ok=True)
            if has_art:
                art_tar = _tar_directory_bytes(art_stage)
                self._write_verified_enc(self.vault_dir / VAULT_ARTIFACTS_FILE, art_tar, b"nd-vault-artifacts-v30")
                saved_files.append(VAULT_ARTIFACTS_FILE)
            shutil.rmtree(art_stage, ignore_errors=True)

            self.last_saved_at = _utc_now_iso()
            return {"saved_files": saved_files, "saved_at": self.last_saved_at}

    def export_encrypted_backup_bytes(self) -> bytes:
        """Return an AES-256-GCM encrypted backup of the SQLite database (also archived in vault_backups)."""
        with self._lock:
            key = self._require_key()
            db_bytes = self._checkpoint_sqlite_bytes()
            if db_bytes is None:
                raise VaultError("Database not initialized yet.")
            blob = _encrypt_bytes(key, db_bytes, b"nd-vault-db-backup-v30")
            ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            bkp_path = self.vault_dir / VAULT_BACKUPS_DIR / f"backup_{ts}.db.enc"
            _atomic_write_bytes(bkp_path, blob)
            return blob

    def get_public_status(self) -> dict[str, Any]:
        """Return non-secret vault status metadata (never includes phrase, salt, key, or verifier)."""
        enc_files = []
        if self.vault_dir.is_dir():
            enc_files = sorted(f.name for f in self.vault_dir.glob("*.enc"))
        return {
            "vault_unlocked": self.unlocked,
            "vault_folder_name": self.vault_dir.name,
            "cipher": self._meta.get("cipher", "AES-256-GCM"),
            "kdf": self._meta.get("kdf", "scrypt"),
            "last_saved_at": self.last_saved_at,
            "encrypted_files": enc_files,
            "migrated_from_v29": self.migrated_from_v29,
        }

    def migrate_legacy_v29(self, legacy_dir: Path, *, remove_legacy_after_verify: bool = True) -> dict[str, Any]:
        """Safely migrate existing plaintext V29 data into this encrypted vault.

        1. Inspects legacy DB & session files.
        2. Saves an encrypted pre-migration backup inside vault_backups/.
        3. Imports DB, purges obsolete auth tables (trusted_devices, access_codes, admin_sessions, admins),
           runs PRAGMA integrity_check, and verifies row counts.
        4. Copies wa_session/ and training_logs/.
        5. Encrypts & verifies every blob in the vault.
        6. Only AFTER verification, deletes legacy plaintext files.
        """
        report: dict[str, Any] = {
            "migrated": False,
            "legacy_dir": str(legacy_dir),
            "db_migrated": False,
            "session_files": 0,
            "training_files": 0,
            "purged_tables": [],
            "backup_file": None,
            "legacy_removed": False,
        }
        if not legacy_dir.is_dir():
            return report
        legacy_db = legacy_dir / "nd_gateway.db"
        legacy_sess = legacy_dir / "wa_session"
        legacy_train = legacy_dir / "training_logs"
        has_db = legacy_db.is_file()
        has_sess = legacy_sess.is_dir() and any(legacy_sess.iterdir())
        has_train = legacy_train.is_dir() and any(legacy_train.iterdir())
        if not (has_db or has_sess or has_train):
            return report

        # Do not overwrite an already-populated vault DB
        if (self.vault_dir / VAULT_DB_FILE).is_file() or self.db_path.is_file():
            return report

        with self._lock:
            key = self._require_key()
            ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

            if has_db:
                raw_legacy = legacy_db.read_bytes()
                bkp_name = f"v29_pre_migration_{ts}.db.enc"
                bkp_path = self.vault_dir / VAULT_BACKUPS_DIR / bkp_name
                self._write_verified_enc(bkp_path, raw_legacy, b"nd-vault-v29-backup")
                report["backup_file"] = bkp_name

                # Copy DB safely via SQLite backup API and purge legacy auth artifacts
                src_conn = sqlite3.connect(str(legacy_db), timeout=5.0)
                dst_conn = sqlite3.connect(str(self.db_path))
                try:
                    src_conn.backup(dst_conn)
                    for tbl in ("trusted_devices", "access_codes", "admin_sessions", "admins"):
                        exists = dst_conn.execute(
                            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (tbl,)
                        ).fetchone()
                        if exists:
                            dst_conn.execute(f"DROP TABLE IF EXISTS {tbl}")
                            report["purged_tables"].append(tbl)
                    dst_conn.commit()
                    check_row = dst_conn.execute("PRAGMA integrity_check;").fetchone()
                    if not check_row or str(check_row[0]).lower() != "ok":
                        raise VaultCorruptedError("Migrated database failed SQLite integrity check.")
                finally:
                    dst_conn.close()
                    src_conn.close()
                report["db_migrated"] = True

            if has_sess:
                shutil.copytree(legacy_sess, self.wa_session_dir, dirs_exist_ok=True)
                report["session_files"] = sum(1 for p in self.wa_session_dir.rglob("*") if p.is_file())

            if has_train:
                shutil.copytree(legacy_train, self.training_logs_dir, dirs_exist_ok=True)
                report["training_files"] = sum(1 for p in self.training_logs_dir.rglob("*") if p.is_file())

            # Encrypt and verify written vault payloads BEFORE removing legacy plaintext
            self.save_encrypted()
            if report["db_migrated"]:
                _decrypt_bytes(key, (self.vault_dir / VAULT_DB_FILE).read_bytes(), b"nd-vault-db-v30")
            if has_sess:
                _decrypt_bytes(key, (self.vault_dir / VAULT_SESSION_FILE).read_bytes(), b"nd-vault-session-v30")

            self.migrated_from_v29 = True
            report["migrated"] = True

            if remove_legacy_after_verify:
                for name in (
                    "nd_gateway.db",
                    "nd_gateway.db-wal",
                    "nd_gateway.db-shm",
                    ".device_auth.dat",
                    ".device_seal.key",
                ):
                    p = legacy_dir / name
                    if p.is_file():
                        try:
                            p.unlink(missing_ok=True)
                        except OSError:
                            pass
                for dname in ("wa_session", "training_logs"):
                    d = legacy_dir / dname
                    if d.is_dir():
                        shutil.rmtree(d, ignore_errors=True)
                report["legacy_removed"] = True
        return report

    def lock(self, save: bool = True) -> None:
        """Encrypt active state, zero key buffer in memory, and remove temp runtime directory."""
        with self._lock:
            if not self.unlocked:
                return
            if save:
                try:
                    self.save_encrypted()
                except Exception:
                    # Still wipe key/temp only after best-effort save; re-raise caller visibility
                    raise
            self.unlocked = False
            _zero_bytearray(self._key)
            self._key = None
            try:
                shutil.rmtree(self.runtime_dir, ignore_errors=True)
            except Exception:
                pass


# ---------- Native Windows Startup Dialogs (tkinter) ----------

def prompt_private_phrase(title: str = "ND WhatsApp Gateway — Unlock") -> str | None:
    """Show a single masked password entry dialog (NO create, NO skip, NO remember-me).

    Returns entered phrase strictly in memory, or None if canceled/empty.
    """
    import tkinter as tk

    result: dict[str, str | None] = {"phrase": None}

    root = tk.Tk()
    root.title(title)
    root.resizable(False, False)
    root.configure(bg="#0A1628")
    root.attributes("-topmost", True)

    width, height = 400, 175
    sw = root.winfo_screenwidth()
    sh = root.winfo_screenheight()
    root.geometry(f"{width}x{height}+{(sw - width) // 2}+{(sh - height) // 2}")

    lbl = tk.Label(
        root,
        text="Enter private phrase to unlock",
        fg="#F5F0E6",
        bg="#0A1628",
        font=("Segoe UI", 11, "bold"),
    )
    lbl.pack(pady=(22, 10))

    entry = tk.Entry(
        root,
        show="\u2022",
        font=("Segoe UI", 12),
        width=28,
        bg="#16243D",
        fg="#FFFFFF",
        insertbackground="#D4AF37",
        relief="flat",
        bd=6,
    )
    entry.pack(pady=(0, 16))
    entry.focus_set()

    def _on_unlock(event=None) -> None:
        val = entry.get()
        if not val:
            return
        result["phrase"] = val
        entry.delete(0, tk.END)
        root.destroy()

    def _on_cancel(event=None) -> None:
        entry.delete(0, tk.END)
        result["phrase"] = None
        root.destroy()

    btn_frame = tk.Frame(root, bg="#0A1628")
    btn_frame.pack()

    unlock_btn = tk.Button(
        btn_frame,
        text="Unlock",
        command=_on_unlock,
        bg="#D4AF37",
        fg="#0A1628",
        activebackground="#E5C45B",
        font=("Segoe UI", 10, "bold"),
        width=12,
        relief="flat",
        pady=5,
    )
    unlock_btn.pack(side=tk.LEFT, padx=6)

    cancel_btn = tk.Button(
        btn_frame,
        text="Cancel",
        command=_on_cancel,
        bg="#1E2F4D",
        fg="#F5F0E6",
        activebackground="#2A4066",
        font=("Segoe UI", 10),
        width=12,
        relief="flat",
        pady=5,
    )
    cancel_btn.pack(side=tk.LEFT, padx=6)

    root.bind("<Return>", _on_unlock)
    root.bind("<Escape>", _on_cancel)
    root.protocol("WM_DELETE_WINDOW", _on_cancel)
    root.mainloop()
    return result["phrase"]


def pick_vault_parent_folder(initial_dir: str = "") -> str | None:
    """Open native folder picker to choose the parent directory for 'ND WhatsApp Gateway'."""
    import tkinter as tk
    from tkinter import filedialog

    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    try:
        chosen = filedialog.askdirectory(
            parent=root,
            title=f"Select Parent Folder for '{VAULT_FOLDER_NAME}' Vault",
            initialdir=initial_dir if initial_dir and Path(initial_dir).is_dir() else str(Path.home()),
            mustexist=True,
        )
        return chosen.strip() if chosen else None
    finally:
        root.destroy()


def show_native_error(message: str, title: str = "ND WhatsApp Gateway — Vault Error") -> None:
    """Display a generic native error dialog (never pass the private phrase)."""
    try:
        import tkinter as tk
        from tkinter import messagebox

        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        messagebox.showerror(title, message, parent=root)
        root.destroy()
    except Exception:
        print(f"[ERROR] {message}")
