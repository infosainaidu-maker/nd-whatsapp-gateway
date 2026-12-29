"""SQLite WAL persistence layer for ND WhatsApp Gateway."""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

from config import DB_PATH


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_today_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


class Database:
    """Thread-safe SQLite database wrapper using WAL mode."""

    def __init__(self, path: Path | str = DB_PATH) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._conn.execute("PRAGMA busy_timeout=5000;")
        self._init_schema()
        self._seed_defaults()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS admins (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    full_name TEXT NOT NULL DEFAULT 'Administrator',
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    last_login_at TEXT
                );

                CREATE TABLE IF NOT EXISTS admin_sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    admin_id INTEGER NOT NULL,
                    token_hash TEXT UNIQUE NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    ip_address TEXT,
                    user_agent TEXT,
                    FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS applications (
                    id TEXT PRIMARY KEY,
                    name TEXT UNIQUE NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    environment TEXT NOT NULL DEFAULT 'production',
                    webhook_url TEXT NOT NULL DEFAULT '',
                    daily_limit INTEGER NOT NULL DEFAULT 1000,
                    rate_limit_per_min INTEGER NOT NULL DEFAULT 60,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS api_keys (
                    id TEXT PRIMARY KEY,
                    app_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    key_prefix TEXT NOT NULL,
                    key_last4 TEXT NOT NULL,
                    key_hash TEXT UNIQUE NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    request_count INTEGER NOT NULL DEFAULT 0,
                    last_used_at TEXT,
                    created_at TEXT NOT NULL,
                    revoked_at TEXT,
                    FOREIGN KEY (app_id) REFERENCES applications(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS messages (
                    id TEXT PRIMARY KEY,
                    app_id TEXT,
                    api_key_id TEXT,
                    recipient TEXT NOT NULL,
                    body TEXT NOT NULL,
                    kind TEXT NOT NULL DEFAULT 'text',
                    reference_id TEXT,
                    status TEXT NOT NULL,
                    provider TEXT NOT NULL DEFAULT 'whatsapp_web_qr',
                    error_message TEXT,
                    created_at TEXT NOT NULL,
                    sent_at TEXT,
                    FOREIGN KEY (app_id) REFERENCES applications(id) ON DELETE SET NULL,
                    FOREIGN KEY (api_key_id) REFERENCES api_keys(id) ON DELETE SET NULL
                );

                CREATE TABLE IF NOT EXISTS otps (
                    id TEXT PRIMARY KEY,
                    app_id TEXT,
                    api_key_id TEXT,
                    recipient TEXT NOT NULL,
                    purpose TEXT NOT NULL DEFAULT 'verification',
                    code_hash TEXT NOT NULL,
                    code_salt TEXT NOT NULL,
                    code_length INTEGER NOT NULL DEFAULT 6,
                    status TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    max_attempts INTEGER NOT NULL DEFAULT 5,
                    expires_at TEXT NOT NULL,
                    verified_at TEXT,
                    message_id TEXT,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (app_id) REFERENCES applications(id) ON DELETE SET NULL,
                    FOREIGN KEY (api_key_id) REFERENCES api_keys(id) ON DELETE SET NULL
                );

                CREATE TABLE IF NOT EXISTS request_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    app_id TEXT,
                    api_key_id TEXT,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    latency_ms INTEGER NOT NULL DEFAULT 0,
                    ip_address TEXT,
                    error_code TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS business_profiles (
                    id TEXT PRIMARY KEY,
                    category TEXT NOT NULL DEFAULT 'shop',
                    business_name TEXT NOT NULL,
                    tagline TEXT NOT NULL DEFAULT '',
                    address TEXT NOT NULL DEFAULT '',
                    phone TEXT NOT NULL DEFAULT '',
                    email TEXT NOT NULL DEFAULT '',
                    currency TEXT NOT NULL DEFAULT '₹',
                    thank_you_note TEXT NOT NULL DEFAULT 'Thank you for choosing us!',
                    default_template TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS trusted_devices (
                    id TEXT PRIMARY KEY,
                    device_token_hash TEXT UNIQUE NOT NULL,
                    device_name TEXT NOT NULL DEFAULT 'Authorized Device',
                    github_login TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    last_used_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    revoked_at TEXT
                );

                CREATE TABLE IF NOT EXISTS access_codes (
                    id TEXT PRIMARY KEY,
                    label TEXT NOT NULL DEFAULT 'Owner Access Code',
                    code_hash TEXT NOT NULL,
                    code_salt TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    expires_at TEXT,
                    created_at TEXT NOT NULL,
                    last_used_at TEXT,
                    revoked_at TEXT
                );

                CREATE TABLE IF NOT EXISTS inbox_messages (
                    id TEXT PRIMARY KEY,
                    wa_message_id TEXT UNIQUE,
                    direction TEXT NOT NULL DEFAULT 'in',
                    contact_name TEXT NOT NULL DEFAULT '',
                    phone TEXT NOT NULL,
                    body TEXT NOT NULL DEFAULT '',
                    media_type TEXT,
                    media_filename TEXT,
                    status TEXT NOT NULL DEFAULT 'received',
                    event_ts TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS webhooks (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    url TEXT NOT NULL,
                    secret TEXT NOT NULL,
                    events_json TEXT NOT NULL DEFAULT '["message.incoming","message.status","connection.status"]',
                    is_active INTEGER NOT NULL DEFAULT 1,
                    last_status_code INTEGER,
                    last_triggered_at TEXT,
                    last_error TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS webhook_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT UNIQUE NOT NULL,
                    event_type TEXT NOT NULL,
                    webhook_id TEXT,
                    direction TEXT NOT NULL DEFAULT 'outbound',
                    payload_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    http_status INTEGER,
                    error_message TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_messages_created ON messages(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_messages_app ON messages(app_id, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_otps_recipient ON otps(recipient, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_logs_created ON request_logs(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_logs_app ON request_logs(app_id, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_inbox_phone ON inbox_messages(phone, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_webhook_events_created ON webhook_events(created_at DESC);
                """
            )
            # Safe additive migrations for existing V2.0.x databases
            msg_cols = {r["name"] for r in cur.execute("PRAGMA table_info(messages)").fetchall()}
            if "idempotency_key" not in msg_cols:
                cur.execute("ALTER TABLE messages ADD COLUMN idempotency_key TEXT")
            if "attempt_count" not in msg_cols:
                cur.execute("ALTER TABLE messages ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 1")
            if "media_type" not in msg_cols:
                cur.execute("ALTER TABLE messages ADD COLUMN media_type TEXT")
            if "state_details" not in msg_cols:
                cur.execute("ALTER TABLE messages ADD COLUMN state_details TEXT")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_messages_idempotency ON messages(idempotency_key)")
            self._conn.commit()

    def _seed_defaults(self) -> None:
        now = utc_now_iso()
        default_settings = {
            "gateway_base_url": "",
            "otp_default_length": "6",
            "otp_default_ttl_seconds": "300",
            "otp_max_attempts": "5",
            "otp_default_template": "Your {brand} verification code is {code}. It expires in {minutes} minutes. Do not share this code.",
            "default_rate_limit_per_min": "60",
            "default_daily_limit": "1000",
            "wa_browser_channel": "auto",
            "wa_headless": "true",
            "wa_send_timeout_seconds": "35",
            "wa_desired_connected": "false",
            "require_api_key_for_admin_send": "false",
        }
        with self._lock:
            for k, v in default_settings.items():
                self._conn.execute(
                    "INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)",
                    (k, v, now),
                )
            self._conn.commit()

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, params)
            self._conn.commit()
            return cur

    def query_one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(sql, params).fetchone()
            return dict(row) if row else None

    def query_all(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    # ---------- Admin & Sessions ----------

    def has_admin(self) -> bool:
        row = self.query_one("SELECT COUNT(*) AS cnt FROM admins")
        return bool(row and row["cnt"] > 0)

    def create_admin(self, username: str, full_name: str, password_hash: str) -> dict[str, Any]:
        now = utc_now_iso()
        cur = self.execute(
            "INSERT INTO admins (username, full_name, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (username.strip().lower(), full_name.strip() or "Administrator", password_hash, now),
        )
        return self.query_one(
            "SELECT id, username, full_name, created_at, last_login_at FROM admins WHERE id = ?",
            (cur.lastrowid,),
        ) or {}

    def get_admin_by_username(self, username: str) -> dict[str, Any] | None:
        return self.query_one(
            "SELECT * FROM admins WHERE username = ?",
            (username.strip().lower(),),
        )

    def update_admin_login(self, admin_id: int) -> None:
        self.execute("UPDATE admins SET last_login_at = ? WHERE id = ?", (utc_now_iso(), admin_id))

    def update_admin_password(self, admin_id: int, new_hash: str) -> None:
        self.execute("UPDATE admins SET password_hash = ? WHERE id = ?", (new_hash, admin_id))

    def create_session(
        self,
        admin_id: int,
        token_hash: str,
        ttl_hours: int,
        ip_address: str = "",
        user_agent: str = "",
    ) -> str:
        now = datetime.now(timezone.utc)
        expires = now + timedelta(hours=max(1, ttl_hours))
        expires_iso = expires.strftime("%Y-%m-%dT%H:%M:%SZ")
        self.execute(
            """
            INSERT INTO admin_sessions (admin_id, token_hash, created_at, expires_at, ip_address, user_agent)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (admin_id, token_hash, now.strftime("%Y-%m-%dT%H:%M:%SZ"), expires_iso, ip_address, user_agent[:240]),
        )
        return expires_iso

    def get_session_admin(self, token_hash: str) -> dict[str, Any] | None:
        now = utc_now_iso()
        return self.query_one(
            """
            SELECT a.id, a.username, a.full_name, a.created_at, a.last_login_at, s.expires_at
            FROM admin_sessions s
            JOIN admins a ON a.id = s.admin_id
            WHERE s.token_hash = ? AND s.expires_at > ?
            """,
            (token_hash, now),
        )

    def delete_session(self, token_hash: str) -> None:
        self.execute("DELETE FROM admin_sessions WHERE token_hash = ?", (token_hash,))

    def delete_all_sessions(self) -> None:
        self.execute("DELETE FROM admin_sessions")

    def purge_expired_sessions(self) -> None:
        self.execute("DELETE FROM admin_sessions WHERE expires_at <= ?", (utc_now_iso(),))

    # ---------- Trusted Devices ----------

    def create_trusted_device(
        self,
        device_token_hash: str,
        device_name: str = "Authorized Device",
        github_login: str = "",
        ttl_hours: int = 8760,
    ) -> dict[str, Any]:
        dev_id = f"dev_{secrets.token_hex(6)}"
        now_dt = datetime.now(timezone.utc)
        now = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        expires = (now_dt + timedelta(hours=max(1, ttl_hours))).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.execute(
            """
            INSERT INTO trusted_devices
            (id, device_token_hash, device_name, github_login, created_at, last_used_at, expires_at, revoked_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
            """,
            (dev_id, device_token_hash, device_name[:120], github_login.strip().lower(), now, now, expires),
        )
        return self.query_one("SELECT * FROM trusted_devices WHERE id = ?", (dev_id,)) or {}

    def get_trusted_device(self, device_token_hash: str) -> dict[str, Any] | None:
        now = utc_now_iso()
        return self.query_one(
            """
            SELECT * FROM trusted_devices
            WHERE device_token_hash = ? AND revoked_at IS NULL AND expires_at > ?
            """,
            (device_token_hash, now),
        )

    def touch_trusted_device(self, dev_id: str) -> None:
        self.execute("UPDATE trusted_devices SET last_used_at = ? WHERE id = ?", (utc_now_iso(), dev_id))

    def revoke_trusted_device(self, device_token_hash: str) -> bool:
        cur = self.execute(
            "UPDATE trusted_devices SET revoked_at = ? WHERE device_token_hash = ? AND revoked_at IS NULL",
            (utc_now_iso(), device_token_hash),
        )
        return cur.rowcount > 0

    def revoke_all_trusted_devices(self) -> None:
        self.execute("UPDATE trusted_devices SET revoked_at = ? WHERE revoked_at IS NULL", (utc_now_iso(),))

    def list_trusted_devices(self, include_revoked: bool = False) -> list[dict[str, Any]]:
        if include_revoked:
            return self.query_all(
                "SELECT id, device_name, github_login, created_at, last_used_at, expires_at, revoked_at "
                "FROM trusted_devices ORDER BY last_used_at DESC"
            )
        return self.query_all(
            "SELECT id, device_name, github_login, created_at, last_used_at, expires_at, revoked_at "
            "FROM trusted_devices WHERE revoked_at IS NULL ORDER BY last_used_at DESC"
        )

    def revoke_trusted_device_by_id(self, dev_id: str) -> bool:
        cur = self.execute(
            "UPDATE trusted_devices SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
            (utc_now_iso(), dev_id),
        )
        return cur.rowcount > 0

    # ---------- Settings ----------

    def get_settings(self) -> dict[str, str]:
        rows = self.query_all("SELECT key, value FROM settings")
        return {r["key"]: r["value"] for r in rows}

    def get_setting(self, key: str, default: str = "") -> str:
        row = self.query_one("SELECT value FROM settings WHERE key = ?", (key,))
        return row["value"] if row else default

    def set_settings(self, updates: dict[str, Any]) -> dict[str, str]:
        now = utc_now_iso()
        with self._lock:
            for k, v in updates.items():
                self._conn.execute(
                    """
                    INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                    """,
                    (str(k), str(v), now),
                )
            self._conn.commit()
        return self.get_settings()

    # ---------- Applications ----------

    def list_applications(self) -> list[dict[str, Any]]:
        today = utc_today_str() + "T00:00:00Z"
        return self.query_all(
            """
            SELECT a.*,
                (SELECT COUNT(*) FROM api_keys k WHERE k.app_id = a.id AND k.is_active = 1) AS active_keys,
                (SELECT COUNT(*) FROM api_keys k WHERE k.app_id = a.id) AS total_keys,
                (SELECT COUNT(*) FROM messages m WHERE m.app_id = a.id) AS total_messages,
                (SELECT COUNT(*) FROM messages m WHERE m.app_id = a.id AND m.created_at >= ?) AS messages_today,
                (SELECT COUNT(*) FROM request_logs l WHERE l.app_id = a.id) AS total_requests
            FROM applications a
            ORDER BY a.created_at ASC
            """,
            (today,),
        )

    def get_application(self, app_id: str) -> dict[str, Any] | None:
        return self.query_one("SELECT * FROM applications WHERE id = ?", (app_id,))

    def create_application(
        self,
        name: str,
        description: str = "",
        environment: str = "production",
        webhook_url: str = "",
        daily_limit: int = 1000,
        rate_limit_per_min: int = 60,
    ) -> dict[str, Any]:
        app_id = f"app_{secrets.token_hex(6)}"
        now = utc_now_iso()
        self.execute(
            """
            INSERT INTO applications
            (id, name, description, environment, webhook_url, daily_limit, rate_limit_per_min, is_active, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
            """,
            (
                app_id,
                name.strip(),
                description.strip(),
                environment.strip() or "production",
                webhook_url.strip(),
                max(1, int(daily_limit)),
                max(1, int(rate_limit_per_min)),
                now,
                now,
            ),
        )
        return self.get_application(app_id) or {}

    def update_application(self, app_id: str, data: dict[str, Any]) -> dict[str, Any] | None:
        existing = self.get_application(app_id)
        if not existing:
            return None
        now = utc_now_iso()
        self.execute(
            """
            UPDATE applications
            SET name = ?, description = ?, environment = ?, webhook_url = ?,
                daily_limit = ?, rate_limit_per_min = ?, is_active = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                str(data.get("name", existing["name"])).strip(),
                str(data.get("description", existing["description"])).strip(),
                str(data.get("environment", existing["environment"])).strip(),
                str(data.get("webhook_url", existing["webhook_url"])).strip(),
                max(1, int(data.get("daily_limit", existing["daily_limit"]))),
                max(1, int(data.get("rate_limit_per_min", existing["rate_limit_per_min"]))),
                1 if data.get("is_active", existing["is_active"]) else 0,
                now,
                app_id,
            ),
        )
        return self.get_application(app_id)

    def delete_application(self, app_id: str) -> bool:
        cur = self.execute("DELETE FROM applications WHERE id = ?", (app_id,))
        return cur.rowcount > 0

    # ---------- API Keys ----------

    def list_api_keys(self, app_id: str | None = None) -> list[dict[str, Any]]:
        if app_id:
            return self.query_all(
                """
                SELECT k.id, k.app_id, a.name AS app_name, k.name, k.key_prefix, k.key_last4,
                       k.is_active, k.request_count, k.last_used_at, k.created_at, k.revoked_at
                FROM api_keys k
                JOIN applications a ON a.id = k.app_id
                WHERE k.app_id = ?
                ORDER BY k.created_at DESC
                """,
                (app_id,),
            )
        return self.query_all(
            """
            SELECT k.id, k.app_id, a.name AS app_name, k.name, k.key_prefix, k.key_last4,
                   k.is_active, k.request_count, k.last_used_at, k.created_at, k.revoked_at
            FROM api_keys k
            JOIN applications a ON a.id = k.app_id
            ORDER BY k.created_at DESC
            """
        )

    def create_api_key(
        self, app_id: str, name: str, key_prefix: str, key_last4: str, key_hash: str
    ) -> dict[str, Any]:
        key_id = f"key_{secrets.token_hex(6)}"
        now = utc_now_iso()
        self.execute(
            """
            INSERT INTO api_keys
            (id, app_id, name, key_prefix, key_last4, key_hash, is_active, request_count, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 1, 0, ?)
            """,
            (key_id, app_id, name.strip(), key_prefix, key_last4, key_hash, now),
        )
        return self.query_one(
            """
            SELECT k.id, k.app_id, a.name AS app_name, k.name, k.key_prefix, k.key_last4,
                   k.is_active, k.request_count, k.last_used_at, k.created_at, k.revoked_at
            FROM api_keys k
            JOIN applications a ON a.id = k.app_id
            WHERE k.id = ?
            """,
            (key_id,),
        ) or {}

    def lookup_api_key_by_hash(self, key_hash: str) -> dict[str, Any] | None:
        return self.query_one(
            """
            SELECT k.*, a.name AS app_name, a.daily_limit, a.rate_limit_per_min, a.is_active AS app_is_active
            FROM api_keys k
            JOIN applications a ON a.id = k.app_id
            WHERE k.key_hash = ?
            """,
            (key_hash,),
        )

    def touch_api_key(self, key_id: str) -> None:
        self.execute(
            "UPDATE api_keys SET request_count = request_count + 1, last_used_at = ? WHERE id = ?",
            (utc_now_iso(), key_id),
        )

    def revoke_api_key(self, key_id: str) -> bool:
        cur = self.execute(
            "UPDATE api_keys SET is_active = 0, revoked_at = ? WHERE id = ? AND is_active = 1",
            (utc_now_iso(), key_id),
        )
        return cur.rowcount > 0

    def reactivate_api_key(self, key_id: str) -> bool:
        cur = self.execute(
            "UPDATE api_keys SET is_active = 1, revoked_at = NULL WHERE id = ?",
            (key_id,),
        )
        return cur.rowcount > 0

    def update_api_key(self, key_id: str, name: str | None = None, is_active: bool | None = None) -> dict[str, Any] | None:
        existing = self.query_one("SELECT * FROM api_keys WHERE id = ?", (key_id,))
        if not existing:
            return None
        new_name = str(name).strip() if name is not None and str(name).strip() else existing["name"]
        new_active = existing["is_active"] if is_active is None else (1 if is_active else 0)
        revoked_at = None if new_active == 1 else (existing["revoked_at"] or utc_now_iso())
        self.execute(
            "UPDATE api_keys SET name = ?, is_active = ?, revoked_at = ? WHERE id = ?",
            (new_name, new_active, revoked_at, key_id),
        )
        return self.query_one(
            """
            SELECT k.id, k.app_id, a.name AS app_name, k.name, k.key_prefix, k.key_last4,
                   k.is_active, k.request_count, k.last_used_at, k.created_at, k.revoked_at
            FROM api_keys k JOIN applications a ON a.id = k.app_id WHERE k.id = ?
            """,
            (key_id,),
        )

    def delete_api_key(self, key_id: str) -> bool:
        cur = self.execute("DELETE FROM api_keys WHERE id = ?", (key_id,))
        return cur.rowcount > 0

    # ---------- Business Profiles / Industry Formats ----------

    def list_business_profiles(self) -> list[dict[str, Any]]:
        return self.query_all("SELECT * FROM business_profiles ORDER BY created_at ASC")

    def get_business_profile(self, profile_id: str) -> dict[str, Any] | None:
        return self.query_one("SELECT * FROM business_profiles WHERE id = ?", (profile_id,))

    def create_business_profile(self, data: dict[str, Any]) -> dict[str, Any]:
        pid = f"prof_{secrets.token_hex(6)}"
        now = utc_now_iso()
        self.execute(
            """
            INSERT INTO business_profiles
            (id, category, business_name, tagline, address, phone, email, currency, thank_you_note, default_template, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                pid,
                str(data.get("category", "shop")).strip().lower() or "shop",
                str(data.get("business_name", "")).strip(),
                str(data.get("tagline", "")).strip(),
                str(data.get("address", "")).strip(),
                str(data.get("phone", "")).strip(),
                str(data.get("email", "")).strip(),
                str(data.get("currency", "₹")).strip() or "₹",
                str(data.get("thank_you_note", "Thank you!")).strip(),
                str(data.get("default_template", "")).strip(),
                now,
                now,
            ),
        )
        return self.get_business_profile(pid) or {}

    def update_business_profile(self, profile_id: str, data: dict[str, Any]) -> dict[str, Any] | None:
        existing = self.get_business_profile(profile_id)
        if not existing:
            return None
        now = utc_now_iso()
        self.execute(
            """
            UPDATE business_profiles
            SET category = ?, business_name = ?, tagline = ?, address = ?, phone = ?, email = ?,
                currency = ?, thank_you_note = ?, default_template = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                str(data.get("category", existing["category"])).strip().lower(),
                str(data.get("business_name", existing["business_name"])).strip(),
                str(data.get("tagline", existing["tagline"])).strip(),
                str(data.get("address", existing["address"])).strip(),
                str(data.get("phone", existing["phone"])).strip(),
                str(data.get("email", existing["email"])).strip(),
                str(data.get("currency", existing["currency"])).strip(),
                str(data.get("thank_you_note", existing["thank_you_note"])).strip(),
                str(data.get("default_template", existing["default_template"])).strip(),
                now,
                profile_id,
            ),
        )
        return self.get_business_profile(profile_id)

    def delete_business_profile(self, profile_id: str) -> bool:
        cur = self.execute("DELETE FROM business_profiles WHERE id = ?", (profile_id,))
        return cur.rowcount > 0

    # ---------- Messages ----------

    def record_message(
        self,
        recipient: str,
        body: str,
        status: str,
        kind: str = "text",
        app_id: str | None = None,
        api_key_id: str | None = None,
        reference_id: str | None = None,
        error_message: str | None = None,
        sent_at: str | None = None,
        idempotency_key: str | None = None,
        attempt_count: int = 1,
        media_type: str | None = None,
        state_details: str | None = None,
    ) -> dict[str, Any]:
        msg_id = f"msg_{secrets.token_hex(8)}"
        now = utc_now_iso()
        self.execute(
            """
            INSERT INTO messages
            (id, app_id, api_key_id, recipient, body, kind, reference_id, status, provider, error_message,
             created_at, sent_at, idempotency_key, attempt_count, media_type, state_details)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'whatsapp_web_qr', ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                msg_id,
                app_id,
                api_key_id,
                recipient,
                body,
                kind,
                reference_id,
                status,
                error_message,
                now,
                sent_at,
                idempotency_key,
                max(1, int(attempt_count)),
                media_type,
                state_details,
            ),
        )
        return self.query_one("SELECT * FROM messages WHERE id = ?", (msg_id,)) or {}

    def get_message_by_idempotency(self, idempotency_key: str, app_id: str | None = None) -> dict[str, Any] | None:
        if not idempotency_key:
            return None
        if app_id:
            return self.query_one(
                "SELECT * FROM messages WHERE idempotency_key = ? AND app_id = ? ORDER BY created_at DESC LIMIT 1",
                (idempotency_key, app_id),
            )
        return self.query_one(
            "SELECT * FROM messages WHERE idempotency_key = ? AND app_id IS NULL ORDER BY created_at DESC LIMIT 1",
            (idempotency_key,),
        )

    def update_message_status(
        self,
        msg_id: str,
        status: str,
        error_message: str | None = None,
        sent_at: str | None = None,
        attempt_count: int | None = None,
        state_details: str | None = None,
    ) -> dict[str, Any] | None:
        fields: list[str] = ["status = ?"]
        vals: list[Any] = [status]
        if error_message is not None:
            fields.append("error_message = ?")
            vals.append(error_message)
        if sent_at is not None:
            fields.append("sent_at = ?")
            vals.append(sent_at)
        if attempt_count is not None:
            fields.append("attempt_count = ?")
            vals.append(int(attempt_count))
        if state_details is not None:
            fields.append("state_details = ?")
            vals.append(state_details)
        vals.append(msg_id)
        self.execute(f"UPDATE messages SET {', '.join(fields)} WHERE id = ?", tuple(vals))
        return self.query_one("SELECT * FROM messages WHERE id = ?", (msg_id,))

    def count_messages_today(self, app_id: str) -> int:
        start = utc_today_str() + "T00:00:00Z"
        row = self.query_one(
            "SELECT COUNT(*) AS cnt FROM messages WHERE app_id = ? AND created_at >= ?",
            (app_id, start),
        )
        return int(row["cnt"]) if row else 0

    def list_messages(
        self,
        search: str = "",
        status: str = "",
        kind: str = "",
        app_id: str = "",
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        where: list[str] = []
        params: list[Any] = []
        if search:
            like = f"%{search}%"
            where.append("(m.recipient LIKE ? OR m.body LIKE ? OR m.id LIKE ? OR IFNULL(m.reference_id,'') LIKE ?)")
            params.extend([like, like, like, like])
        if status:
            where.append("m.status = ?")
            params.append(status)
        if kind:
            where.append("m.kind = ?")
            params.append(kind)
        if app_id:
            where.append("m.app_id = ?")
            params.append(app_id)
        where_sql = ("WHERE " + " AND ".join(where)) if where else ""
        total_row = self.query_one(f"SELECT COUNT(*) AS cnt FROM messages m {where_sql}", tuple(params))
        total = int(total_row["cnt"]) if total_row else 0
        rows = self.query_all(
            f"""
            SELECT m.*, a.name AS app_name
            FROM messages m
            LEFT JOIN applications a ON a.id = m.app_id
            {where_sql}
            ORDER BY m.created_at DESC
            LIMIT ? OFFSET ?
            """,
            tuple(params + [max(1, min(500, limit)), max(0, offset)]),
        )
        return rows, total

    # ---------- OTPs ----------

    def create_otp(
        self,
        recipient: str,
        purpose: str,
        code_hash: str,
        code_salt: str,
        code_length: int,
        ttl_seconds: int,
        max_attempts: int,
        status: str,
        app_id: str | None = None,
        api_key_id: str | None = None,
        message_id: str | None = None,
    ) -> dict[str, Any]:
        otp_id = f"otp_{secrets.token_hex(8)}"
        now = datetime.now(timezone.utc)
        expires = now + timedelta(seconds=max(30, min(3600, int(ttl_seconds))))
        self.execute(
            """
            INSERT INTO otps
            (id, app_id, api_key_id, recipient, purpose, code_hash, code_salt, code_length,
             status, attempts, max_attempts, expires_at, message_id, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
            """,
            (
                otp_id,
                app_id,
                api_key_id,
                recipient,
                purpose.strip() or "verification",
                code_hash,
                code_salt,
                code_length,
                status,
                max(1, min(10, int(max_attempts))),
                expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
                message_id,
                now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            ),
        )
        return self.query_one(
            """
            SELECT id, app_id, api_key_id, recipient, purpose, code_length, status,
                   attempts, max_attempts, expires_at, verified_at, message_id, created_at
            FROM otps WHERE id = ?
            """,
            (otp_id,),
        ) or {}

    def get_otp_for_verify(
        self, otp_id: str | None = None, recipient: str | None = None, purpose: str | None = None
    ) -> dict[str, Any] | None:
        if otp_id:
            return self.query_one("SELECT * FROM otps WHERE id = ?", (otp_id,))
        if recipient:
            if purpose:
                return self.query_one(
                    "SELECT * FROM otps WHERE recipient = ? AND purpose = ? ORDER BY created_at DESC LIMIT 1",
                    (recipient, purpose),
                )
            return self.query_one(
                "SELECT * FROM otps WHERE recipient = ? ORDER BY created_at DESC LIMIT 1",
                (recipient,),
            )
        return None

    def update_otp(self, otp_id: str, **fields: Any) -> None:
        if not fields:
            return
        cols = ", ".join(f"{k} = ?" for k in fields.keys())
        vals = list(fields.values()) + [otp_id]
        self.execute(f"UPDATE otps SET {cols} WHERE id = ?", tuple(vals))

    def list_otps(self, limit: int = 100) -> list[dict[str, Any]]:
        return self.query_all(
            """
            SELECT o.id, o.app_id, a.name AS app_name, o.recipient, o.purpose, o.code_length,
                   o.status, o.attempts, o.max_attempts, o.expires_at, o.verified_at,
                   o.message_id, o.created_at
            FROM otps o
            LEFT JOIN applications a ON a.id = o.app_id
            ORDER BY o.created_at DESC
            LIMIT ?
            """,
            (max(1, min(300, limit)),),
        )

    # ---------- Logs & Usage ----------

    def log_request(
        self,
        method: str,
        path: str,
        status_code: int,
        latency_ms: int,
        ip_address: str = "",
        app_id: str | None = None,
        api_key_id: str | None = None,
        error_code: str | None = None,
    ) -> None:
        self.execute(
            """
            INSERT INTO request_logs
            (app_id, api_key_id, method, path, status_code, latency_ms, ip_address, error_code, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (app_id, api_key_id, method, path, status_code, latency_ms, ip_address, error_code, utc_now_iso()),
        )

    def list_logs(self, limit: int = 100, app_id: str = "") -> list[dict[str, Any]]:
        if app_id:
            return self.query_all(
                """
                SELECT l.*, a.name AS app_name
                FROM request_logs l
                LEFT JOIN applications a ON a.id = l.app_id
                WHERE l.app_id = ?
                ORDER BY l.created_at DESC LIMIT ?
                """,
                (app_id, max(1, min(500, limit))),
            )
        return self.query_all(
            """
            SELECT l.*, a.name AS app_name
            FROM request_logs l
            LEFT JOIN applications a ON a.id = l.app_id
            ORDER BY l.created_at DESC LIMIT ?
            """,
            (max(1, min(500, limit)),),
        )

    def get_usage_summary(self, app_id: str | None = None, api_key_id: str | None = None) -> dict[str, Any]:
        today = utc_today_str() + "T00:00:00Z"
        where_msg = []
        params_msg: list[Any] = []
        where_req = []
        params_req: list[Any] = []
        where_otp = []
        params_otp: list[Any] = []
        if app_id:
            where_msg.append("app_id = ?")
            params_msg.append(app_id)
            where_req.append("app_id = ?")
            params_req.append(app_id)
            where_otp.append("app_id = ?")
            params_otp.append(app_id)
        if api_key_id:
            where_msg.append("api_key_id = ?")
            params_msg.append(api_key_id)
            where_req.append("api_key_id = ?")
            params_req.append(api_key_id)
            where_otp.append("api_key_id = ?")
            params_otp.append(api_key_id)

        def w(parts: list[str]) -> str:
            return ("WHERE " + " AND ".join(parts)) if parts else ""

        def w_and(parts: list[str], extra: str) -> str:
            return "WHERE " + " AND ".join(parts + [extra])

        msg_total = self.query_one(f"SELECT COUNT(*) AS c FROM messages {w(where_msg)}", tuple(params_msg))
        msg_sent = self.query_one(
            f"SELECT COUNT(*) AS c FROM messages {w_and(where_msg, 'status = ?')}",
            tuple(params_msg + ["sent"]),
        )
        msg_failed = self.query_one(
            f"SELECT COUNT(*) AS c FROM messages {w_and(where_msg, 'status = ?')}",
            tuple(params_msg + ["failed"]),
        )
        msg_today = self.query_one(
            f"SELECT COUNT(*) AS c FROM messages {w_and(where_msg, 'created_at >= ?')}",
            tuple(params_msg + [today]),
        )
        otp_total = self.query_one(f"SELECT COUNT(*) AS c FROM otps {w(where_otp)}", tuple(params_otp))
        otp_verified = self.query_one(
            f"SELECT COUNT(*) AS c FROM otps {w_and(where_otp, 'status = ?')}",
            tuple(params_otp + ["verified"]),
        )
        req_total = self.query_one(f"SELECT COUNT(*) AS c FROM request_logs {w(where_req)}", tuple(params_req))
        req_today = self.query_one(
            f"SELECT COUNT(*) AS c FROM request_logs {w_and(where_req, 'created_at >= ?')}",
            tuple(params_req + [today]),
        )

        # Last 7 days daily breakdown
        daily_rows = self.query_all(
            f"""
            SELECT substr(created_at, 1, 10) AS day,
                   SUM(CASE WHEN status = 'sent' THEN 1 ELSE 0 END) AS sent,
                   SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed,
                   COUNT(*) AS total
            FROM messages
            {w(where_msg)}
            GROUP BY substr(created_at, 1, 10)
            ORDER BY day DESC
            LIMIT 7
            """,
            tuple(params_msg),
        )
        daily_rows.reverse()

        result = {
            "total_requests": int(req_total["c"]) if req_total else 0,
            "requests_today": int(req_today["c"]) if req_today else 0,
            "total_messages": int(msg_total["c"]) if msg_total else 0,
            "messages_sent": int(msg_sent["c"]) if msg_sent else 0,
            "messages_failed": int(msg_failed["c"]) if msg_failed else 0,
            "messages_today": int(msg_today["c"]) if msg_today else 0,
            "total_otps": int(otp_total["c"]) if otp_total else 0,
            "otps_verified": int(otp_verified["c"]) if otp_verified else 0,
            "daily_series": daily_rows,
        }
        if not app_id and not api_key_id:
            apps_cnt = self.query_one("SELECT COUNT(*) AS c FROM applications")
            keys_cnt = self.query_one("SELECT COUNT(*) AS c FROM api_keys WHERE is_active = 1")
            result["total_applications"] = int(apps_cnt["c"]) if apps_cnt else 0
            result["active_api_keys"] = int(keys_cnt["c"]) if keys_cnt else 0
        return result

    def export_backup_bytes(self) -> bytes:
        with self._lock:
            self._conn.commit()
        return self.path.read_bytes()

    # ---------- V29 Access Codes ----------

    def has_any_access_code(self, active_only: bool = False) -> bool:
        if active_only:
            now = utc_now_iso()
            row = self.query_one(
                "SELECT COUNT(*) AS cnt FROM access_codes "
                "WHERE is_active = 1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)",
                (now,),
            )
        else:
            row = self.query_one("SELECT COUNT(*) AS cnt FROM access_codes")
        return bool(row and row["cnt"] > 0)

    def create_access_code(
        self,
        label: str,
        code_hash: str,
        code_salt: str,
        expires_at: str | None = None,
    ) -> dict[str, Any]:
        cid = f"ac_{secrets.token_hex(6)}"
        now = utc_now_iso()
        self.execute(
            """
            INSERT INTO access_codes (id, label, code_hash, code_salt, is_active, expires_at, created_at)
            VALUES (?, ?, ?, ?, 1, ?, ?)
            """,
            (cid, (label or "Owner Access Code").strip()[:80], code_hash, code_salt, expires_at, now),
        )
        return self.query_one(
            "SELECT id, label, is_active, expires_at, created_at, last_used_at, revoked_at FROM access_codes WHERE id = ?",
            (cid,),
        ) or {}

    def list_access_codes(self) -> list[dict[str, Any]]:
        return self.query_all(
            "SELECT id, label, is_active, expires_at, created_at, last_used_at, revoked_at "
            "FROM access_codes ORDER BY created_at DESC"
        )

    def get_active_access_codes_for_verify(self) -> list[dict[str, Any]]:
        return self.query_all(
            "SELECT id, label, code_hash, code_salt, is_active, expires_at, revoked_at FROM access_codes"
        )

    def touch_access_code(self, code_id: str) -> None:
        self.execute("UPDATE access_codes SET last_used_at = ? WHERE id = ?", (utc_now_iso(), code_id))

    def revoke_access_code(self, code_id: str) -> bool:
        cur = self.execute(
            "UPDATE access_codes SET is_active = 0, revoked_at = ? WHERE id = ? AND is_active = 1",
            (utc_now_iso(), code_id),
        )
        return cur.rowcount > 0

    def delete_access_code(self, code_id: str) -> bool:
        cur = self.execute("DELETE FROM access_codes WHERE id = ?", (code_id,))
        return cur.rowcount > 0

    # ---------- V29 API Key Regeneration ----------

    def regenerate_api_key(
        self, key_id: str, new_prefix: str, new_last4: str, new_hash: str
    ) -> dict[str, Any] | None:
        existing = self.query_one("SELECT * FROM api_keys WHERE id = ?", (key_id,))
        if not existing:
            return None
        self.execute(
            """
            UPDATE api_keys
            SET key_prefix = ?, key_last4 = ?, key_hash = ?, is_active = 1, revoked_at = NULL
            WHERE id = ?
            """,
            (new_prefix, new_last4, new_hash, key_id),
        )
        return self.query_one(
            """
            SELECT k.id, k.app_id, a.name AS app_name, k.name, k.key_prefix, k.key_last4,
                   k.is_active, k.request_count, k.last_used_at, k.created_at, k.revoked_at
            FROM api_keys k JOIN applications a ON a.id = k.app_id WHERE k.id = ?
            """,
            (key_id,),
        )

    # ---------- V29 Real Inbox & Conversations ----------

    def upsert_inbox_message(
        self,
        *,
        wa_message_id: str | None,
        direction: str,
        contact_name: str,
        phone: str,
        body: str,
        media_type: str | None = None,
        media_filename: str | None = None,
        status: str = "received",
        event_ts: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Insert a genuine inbox message if not already recorded. Returns (row, is_new)."""
        if wa_message_id:
            existing = self.query_one("SELECT * FROM inbox_messages WHERE wa_message_id = ?", (wa_message_id,))
            if existing:
                return existing, False
        mid = f"inb_{secrets.token_hex(8)}"
        now = utc_now_iso()
        ts = event_ts or now
        self.execute(
            """
            INSERT INTO inbox_messages
            (id, wa_message_id, direction, contact_name, phone, body, media_type, media_filename, status, event_ts, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (mid, wa_message_id, direction, (contact_name or "").strip()[:120], (phone or "").strip()[:64], body or "", media_type, media_filename, status, ts, now),
        )
        return (self.query_one("SELECT * FROM inbox_messages WHERE id = ?", (mid,)) or {}), True

    def list_inbox_messages(
        self,
        search: str = "",
        phone: str = "",
        direction: str = "",
        status: str = "",
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        where: list[str] = []
        params: list[Any] = []
        if search:
            like = f"%{search}%"
            where.append("(phone LIKE ? OR contact_name LIKE ? OR body LIKE ?)")
            params.extend([like, like, like])
        if phone:
            where.append("phone = ?")
            params.append(phone)
        if direction:
            where.append("direction = ?")
            params.append(direction)
        if status:
            where.append("status = ?")
            params.append(status)
        wsql = ("WHERE " + " AND ".join(where)) if where else ""
        return self.query_all(
            f"SELECT * FROM inbox_messages {wsql} ORDER BY created_at DESC LIMIT ?",
            tuple(params + [max(1, min(300, limit))]),
        )

    def list_inbox_conversations(self, limit: int = 50, search: str = "") -> list[dict[str, Any]]:
        if search:
            like = f"%{search}%"
            return self.query_all(
                """
                SELECT phone,
                       MAX(contact_name) AS contact_name,
                       COUNT(*) AS message_count,
                       MAX(created_at) AS last_message_at,
                       (SELECT body FROM inbox_messages i2 WHERE i2.phone = i1.phone ORDER BY i2.created_at DESC LIMIT 1) AS last_body,
                       (SELECT direction FROM inbox_messages i2 WHERE i2.phone = i1.phone ORDER BY i2.created_at DESC LIMIT 1) AS last_direction,
                       (SELECT status FROM inbox_messages i2 WHERE i2.phone = i1.phone ORDER BY i2.created_at DESC LIMIT 1) AS last_status
                FROM inbox_messages i1
                WHERE phone LIKE ? OR contact_name LIKE ? OR body LIKE ?
                GROUP BY phone
                ORDER BY last_message_at DESC
                LIMIT ?
                """,
                (like, like, like, max(1, min(200, limit))),
            )
        return self.query_all(
            """
            SELECT phone,
                   MAX(contact_name) AS contact_name,
                   COUNT(*) AS message_count,
                   MAX(created_at) AS last_message_at,
                   (SELECT body FROM inbox_messages i2 WHERE i2.phone = i1.phone ORDER BY i2.created_at DESC LIMIT 1) AS last_body,
                   (SELECT direction FROM inbox_messages i2 WHERE i2.phone = i1.phone ORDER BY i2.created_at DESC LIMIT 1) AS last_direction,
                   (SELECT status FROM inbox_messages i2 WHERE i2.phone = i1.phone ORDER BY i2.created_at DESC LIMIT 1) AS last_status
            FROM inbox_messages i1
            GROUP BY phone
            ORDER BY last_message_at DESC
            LIMIT ?
            """,
            (max(1, min(200, limit)),),
        )

    # ---------- V29 Webhooks & Signed Events ----------

    def create_webhook(self, name: str, url: str, secret: str, events: list[str]) -> dict[str, Any]:
        wid = f"wh_{secrets.token_hex(6)}"
        now = utc_now_iso()
        self.execute(
            """
            INSERT INTO webhooks (id, name, url, secret, events_json, is_active, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, 1, ?, ?)
            """,
            (wid, name.strip()[:80], url.strip(), secret, json.dumps(events), now, now),
        )
        return self.get_webhook(wid) or {}

    def get_webhook(self, webhook_id: str, include_secret: bool = False) -> dict[str, Any] | None:
        row = self.query_one("SELECT * FROM webhooks WHERE id = ?", (webhook_id,))
        if row:
            try:
                row["events"] = json.loads(row.get("events_json") or "[]")
            except Exception:
                row["events"] = []
            if not include_secret:
                sec = str(row.pop("secret", "") or "")
                row["secret_preview"] = (sec[:8] + "..." + sec[-4:]) if len(sec) > 12 else "****"
        return row

    def list_webhooks(self, include_secret: bool = False) -> list[dict[str, Any]]:
        rows = self.query_all("SELECT * FROM webhooks ORDER BY created_at DESC")
        for r in rows:
            try:
                r["events"] = json.loads(r.get("events_json") or "[]")
            except Exception:
                r["events"] = []
            if not include_secret:
                sec = str(r.pop("secret", "") or "")
                r["secret_preview"] = (sec[:8] + "..." + sec[-4:]) if len(sec) > 12 else "****"
        return rows

    def update_webhook(self, webhook_id: str, data: dict[str, Any]) -> dict[str, Any] | None:
        existing = self.get_webhook(webhook_id)
        if not existing:
            return None
        name = str(data.get("name", existing["name"])).strip()[:80]
        url = str(data.get("url", existing["url"])).strip()
        events = data.get("events") if isinstance(data.get("events"), list) else existing.get("events", [])
        is_active = 1 if data.get("is_active", existing["is_active"]) else 0
        self.execute(
            "UPDATE webhooks SET name = ?, url = ?, events_json = ?, is_active = ?, updated_at = ? WHERE id = ?",
            (name, url, json.dumps(events), is_active, utc_now_iso(), webhook_id),
        )
        return self.get_webhook(webhook_id)

    def delete_webhook(self, webhook_id: str) -> bool:
        cur = self.execute("DELETE FROM webhooks WHERE id = ?", (webhook_id,))
        return cur.rowcount > 0

    def touch_webhook_delivery(self, webhook_id: str, status_code: int | None, error_message: str | None = None) -> None:
        self.execute(
            "UPDATE webhooks SET last_status_code = ?, last_triggered_at = ?, last_error = ? WHERE id = ?",
            (status_code, utc_now_iso(), error_message, webhook_id),
        )

    def has_webhook_event(self, event_id: str) -> bool:
        row = self.query_one("SELECT 1 FROM webhook_events WHERE event_id = ?", (event_id,))
        return bool(row)

    def record_webhook_event(
        self,
        *,
        event_id: str,
        event_type: str,
        payload_json: str,
        status: str,
        webhook_id: str | None = None,
        direction: str = "outbound",
        http_status: int | None = None,
        error_message: str | None = None,
    ) -> bool:
        """Record a webhook event with duplicate-event_id protection. Returns True if newly inserted."""
        try:
            self.execute(
                """
                INSERT INTO webhook_events
                (event_id, event_type, webhook_id, direction, payload_json, status, http_status, error_message, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (event_id, event_type, webhook_id, direction, payload_json, status, http_status, error_message, utc_now_iso()),
            )
            return True
        except sqlite3.IntegrityError:
            return False

    def list_webhook_events(self, limit: int = 80, direction: str = "") -> list[dict[str, Any]]:
        if direction:
            return self.query_all(
                "SELECT id, event_id, event_type, webhook_id, direction, status, http_status, error_message, created_at "
                "FROM webhook_events WHERE direction = ? ORDER BY id DESC LIMIT ?",
                (direction, max(1, min(300, limit))),
            )
        return self.query_all(
            "SELECT id, event_id, event_type, webhook_id, direction, status, http_status, error_message, created_at "
            "FROM webhook_events ORDER BY id DESC LIMIT ?",
            (max(1, min(300, limit)),),
        )
