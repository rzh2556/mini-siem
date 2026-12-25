"""系统存储：管理员账号、JWT 密钥、运行参数覆盖值（独立于业务存储）。"""
from __future__ import annotations

import hashlib
import json
import logging
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import jwt

from app.config import settings

logger = logging.getLogger(__name__)

# PBKDF2 迭代次数：兼顾安全性与 1~2G 小服务器的 CPU 开销
PBKDF2_ITERATIONS = 200_000

# 允许在后台修改并热生效的配置项白名单（键名与 app.config.Settings 字段一致）
# 值同时用于：启动时覆盖 settings、后台保存时类型校验
EDITABLE_SETTINGS: dict[str, type] = {
    "es_retention_days": int,
    "alert_cooldown": int,
    "min_alert_severity": str,
    "ip_whitelist": str,
    "ignore_internal_src": bool,
    "geoip_online_fallback": bool,
    "geoip_offline_only": bool,
    "geoip_prefer_online": bool,
    "geoip_db_path": str,
    "log_level": str,
    "cors_origins": str,
    "api_token": str,
    "agent_token": str,
    "agent_ingest_enabled": bool,
    "agent_ingest_encryption_required": bool,
    "rules_reload_interval": int,
    "max_upload_mb": int,
    "max_upload_lines": int,
    "asset_auto_discovery": bool,
    "risk_half_life_hours": float,
    "risk_severity_weights": dict,
    "risk_importance_weights": dict,
}

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    username      TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    must_change   INTEGER NOT NULL DEFAULT 1,
    token_version INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'admin',
    display_name  TEXT,
    enabled       INTEGER NOT NULL DEFAULT 1,
    email         TEXT,
    admin_ai      INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS kv (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ai_analyses (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id      TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    model         TEXT NOT NULL,
    operator      TEXT NOT NULL,
    content       TEXT NOT NULL,
    config_source TEXT NOT NULL DEFAULT 'admin'
);
CREATE INDEX IF NOT EXISTS idx_ai_analyses_alert ON ai_analyses (alert_id, id DESC);
CREATE TABLE IF NOT EXISTS user_ai_configs (
    username      TEXT PRIMARY KEY,
    config        TEXT NOT NULL DEFAULT '{}',
    updated_at    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS host_firewall_settings (
    hostname    TEXT PRIMARY KEY,
    provider    TEXT NOT NULL DEFAULT 'auto',
    updated_by  TEXT,
    updated_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ingest_envelopes (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at  TEXT NOT NULL,
    agent_id     TEXT NOT NULL DEFAULT '',
    kid          TEXT NOT NULL DEFAULT '',
    nonce_id     TEXT NOT NULL DEFAULT '',
    ts           INTEGER NOT NULL DEFAULT 0,
    h_plain      TEXT NOT NULL DEFAULT '',
    h_cipher     TEXT NOT NULL DEFAULT '',
    h_recv       TEXT NOT NULL DEFAULT '',
    h_dec        TEXT NOT NULL DEFAULT '',
    cipher_hash_ok INTEGER NOT NULL DEFAULT 0,
    plain_hash_ok  INTEGER NOT NULL DEFAULT 0,
    accepted     INTEGER NOT NULL DEFAULT 0,
    alerts       INTEGER NOT NULL DEFAULT 0,
    status       TEXT NOT NULL DEFAULT 'ok',
    error        TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ingest_envelopes_received ON ingest_envelopes (received_at DESC);
CREATE TABLE IF NOT EXISTS firewall_bans (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ip            TEXT NOT NULL,
    rule_id       TEXT,
    alert_id      TEXT,
    reason        TEXT NOT NULL DEFAULT '',
    provider      TEXT NOT NULL DEFAULT '',
    operator      TEXT NOT NULL DEFAULT 'auto',
    dry_run       INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL,
    expires_at    TEXT,
    removed_at    TEXT,
    remove_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_firewall_bans_active ON firewall_bans (ip, removed_at);
CREATE TABLE IF NOT EXISTS user_hosts (
    username TEXT NOT NULL,
    hostname TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (username, hostname)
);
CREATE TABLE IF NOT EXISTS agents (
    agent_id      TEXT PRIMARY KEY,
    hostname      TEXT NOT NULL,
    version       TEXT NOT NULL DEFAULT '',
    platform      TEXT NOT NULL DEFAULT '',
    capabilities  TEXT NOT NULL DEFAULT '[]',
    firewalls     TEXT NOT NULL DEFAULT '[]',
    privileged    INTEGER NOT NULL DEFAULT 0,
    ip            TEXT NOT NULL DEFAULT '',
    last_seen     TEXT NOT NULL,
    registered_at TEXT NOT NULL,
    assets        TEXT NOT NULL DEFAULT '{}',
    config        TEXT NOT NULL DEFAULT '{}',
    config_version INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_agents_hostname ON agents (hostname);
CREATE TABLE IF NOT EXISTS agent_commands (
    id          TEXT PRIMARY KEY,
    agent_id    TEXT NOT NULL,
    hostname    TEXT NOT NULL,
    action      TEXT NOT NULL,
    params      TEXT NOT NULL DEFAULT '{}',
    status      TEXT NOT NULL DEFAULT 'pending',
    result      TEXT,
    issued_by   TEXT,
    issued_at   TEXT NOT NULL,
    dispatched_at TEXT,
    done_at     TEXT
);
CREATE INDEX IF NOT EXISTS idx_agent_commands_agent ON agent_commands (agent_id, status);
CREATE INDEX IF NOT EXISTS idx_agent_commands_host ON agent_commands (hostname, issued_at DESC);
"""


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), PBKDF2_ITERATIONS
    ).hex()
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, iterations_text, salt, expected = stored.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt), int(iterations_text)
        ).hex()
        return secrets.compare_digest(digest, expected)
    except (ValueError, TypeError):
        return False


DUMMY_PASSWORD_SALT = "00000000000000000000000000000000"
_dummy_hash_cache: str | None = None


def verify_dummy_password(password: str) -> None:
    """对不存在的账号也执行一次等价 PBKDF2 计算，抹平登录接口的计时差异，防止枚举用户名。"""
    global _dummy_hash_cache
    if _dummy_hash_cache is None:
        digest = hashlib.pbkdf2_hmac(
            "sha256",
            b"dummy-password-for-timing-equalization",
            bytes.fromhex(DUMMY_PASSWORD_SALT),
            PBKDF2_ITERATIONS,
        ).hex()
        _dummy_hash_cache = f"pbkdf2_sha256${PBKDF2_ITERATIONS}${DUMMY_PASSWORD_SALT}${digest}"
    verify_password(password, _dummy_hash_cache)


class SystemStore:

    def __init__(self, path: str) -> None:
        self.path = Path(path)
        if str(self.path.parent) not in ("", "."):
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA_SQL)
            self._migrate()
            self._conn.commit()

    def _migrate(self) -> None:
        """把旧版本系统库补齐到当前表结构（只做新增列，幂等）。"""
        columns = {
            row["name"]
            for row in self._conn.execute("PRAGMA table_info(users)").fetchall()
        }
        if "token_version" not in columns:
            self._conn.execute(
                "ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0"
            )
            logger.info("系统库迁移：users 表新增 token_version 列")
        for name, ddl in (
            ("role", "ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'"),
            ("display_name", "ALTER TABLE users ADD COLUMN display_name TEXT"),
            ("enabled", "ALTER TABLE users ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1"),
            ("email", "ALTER TABLE users ADD COLUMN email TEXT"),
            ("admin_ai", "ALTER TABLE users ADD COLUMN admin_ai INTEGER NOT NULL DEFAULT 0"),
        ):
            if name not in columns:
                self._conn.execute(ddl)
                logger.info("系统库迁移：users 表新增 %s 列", name)
        ban_columns = {
            row["name"] for row in self._conn.execute("PRAGMA table_info(firewall_bans)").fetchall()
        }
        for name, ddl in (
            ("hostname", "ALTER TABLE firewall_bans ADD COLUMN hostname TEXT NOT NULL DEFAULT ''"),
            ("agent_id", "ALTER TABLE firewall_bans ADD COLUMN agent_id TEXT NOT NULL DEFAULT ''"),
            ("command_id", "ALTER TABLE firewall_bans ADD COLUMN command_id TEXT NOT NULL DEFAULT ''"),
        ):
            if name not in ban_columns:
                self._conn.execute(ddl)
                logger.info("系统库迁移：firewall_bans 表新增 %s 列", name)
        agent_columns = {
            row["name"] for row in self._conn.execute("PRAGMA table_info(agents)").fetchall()
        }
        for name, ddl in (
            ("assets", "ALTER TABLE agents ADD COLUMN assets TEXT NOT NULL DEFAULT '{}'"),
            ("config", "ALTER TABLE agents ADD COLUMN config TEXT NOT NULL DEFAULT '{}'"),
            ("config_version", "ALTER TABLE agents ADD COLUMN config_version INTEGER NOT NULL DEFAULT 0"),
        ):
            if name not in agent_columns:
                self._conn.execute(ddl)
                logger.info("系统库迁移：agents 表新增 %s 列", name)
        analysis_columns = {
            row["name"] for row in self._conn.execute("PRAGMA table_info(ai_analyses)").fetchall()
        }
        if "config_source" not in analysis_columns:
            self._conn.execute(
                "ALTER TABLE ai_analyses ADD COLUMN config_source TEXT NOT NULL DEFAULT 'admin'"
            )
            logger.info("系统库迁移：ai_analyses 表新增 config_source 列")
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()


    def store_analysis(
        self, alert_id: str, model: str, operator: str, content: str, keep: int = 5,
        config_source: str = "admin",
    ) -> dict[str, Any]:
        """保存一次 AI 分析结果；config_source 记录用的是个人 API（personal）还是管理员 API（admin）。"""
        created_at = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                "INSERT INTO ai_analyses (alert_id, created_at, model, operator, content, config_source) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (alert_id, created_at, model, operator, content, config_source),
            )
            self._conn.execute(
                "DELETE FROM ai_analyses WHERE alert_id = ? AND id NOT IN ("
                "  SELECT id FROM ai_analyses WHERE alert_id = ? ORDER BY id DESC LIMIT ?"
                ")",
                (alert_id, alert_id, keep),
            )
            self._conn.commit()
        return {
            "model": model, "operator": operator, "content": content,
            "created_at": created_at, "config_source": config_source,
        }

    def latest_analysis(self, alert_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT created_at, model, operator, content, config_source FROM ai_analyses "
                "WHERE alert_id = ? ORDER BY id DESC LIMIT 1",
                (alert_id,),
            ).fetchone()
        return dict(row) if row else None

    def analysis_history(self, alert_id: str, limit: int = 5) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT created_at, model, operator, content, config_source FROM ai_analyses "
                "WHERE alert_id = ? ORDER BY id DESC LIMIT ?",
                (alert_id, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def purge_analyses(self, alert_id: str) -> int:
        with self._lock:
            cursor = self._conn.execute("DELETE FROM ai_analyses WHERE alert_id = ?", (alert_id,))
            self._conn.commit()
        return cursor.rowcount

    def purge_all_analyses(self) -> int:
        with self._lock:
            cursor = self._conn.execute("DELETE FROM ai_analyses")
            self._conn.commit()
        return cursor.rowcount


    def ensure_admin(self, username: str, password: str, must_change: bool) -> bool:
        """首次启动时创建管理员账号；已存在则不处理。返回是否新建。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT username FROM users WHERE username = ?", (username,)
            ).fetchone()
            if row:
                return False
            self._conn.execute(
                "INSERT INTO users (username, password_hash, must_change, created_at, role, display_name, enabled) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    username,
                    hash_password(password),
                    1 if must_change else 0,
                    datetime.now(timezone.utc).isoformat(),
                    "admin",
                    None,
                    1,
                ),
            )
            self._conn.commit()
            logger.info("已创建管理员账号：%s（%s）", username, "需尽快修改默认密码" if must_change else "使用环境变量密码")
            return True

    def authenticate(self, username: str, password: str) -> dict[str, Any] | None:
        """校验账号密码；账号不存在时同样执行 PBKDF2，停用账号即使密码正确也拒绝。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT username, password_hash, must_change, role, display_name, enabled, email "
                "FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        if not row:
            verify_dummy_password(password)
            return None
        if not verify_password(password, row["password_hash"]):
            return None
        if not row["enabled"]:
            return None
        return {
            "username": row["username"],
            "must_change": bool(row["must_change"]),
            "role": row["role"] or "operator",
            "display_name": row["display_name"],
            "email": row["email"],
        }

    def list_users(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT username, role, display_name, enabled, must_change, created_at, email, admin_ai "
                "FROM users ORDER BY created_at ASC"
            ).fetchall()
        return [dict(row) for row in rows]

    def get_user(self, username: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT username, role, display_name, enabled, must_change, created_at, email, admin_ai "
                "FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        return dict(row) if row else None

    def create_user(
        self,
        username: str,
        password: str,
        *,
        role: str = "operator",
        display_name: str | None = None,
        must_change: bool = True,
        email: str | None = None,
        admin_ai: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            if self._conn.execute(
                "SELECT 1 FROM users WHERE username = ?", (username,)
            ).fetchone():
                raise ValueError(f"账号 {username} 已存在")
            self._conn.execute(
                "INSERT INTO users (username, password_hash, must_change, created_at, role, display_name, enabled, email, admin_ai) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    username,
                    hash_password(password),
                    1 if must_change else 0,
                    datetime.now(timezone.utc).isoformat(),
                    role,
                    display_name,
                    1,
                    email,
                    1 if admin_ai else 0,
                ),
            )
            self._conn.commit()
        logger.info("已创建账号：%s（角色 %s）", username, role)
        return self.get_user(username) or {}

    def update_user(
        self,
        username: str,
        *,
        role: str | None = None,
        display_name: str | None = None,
        enabled: bool | None = None,
        email: str | None = None,
        admin_ai: bool | None = None,
    ) -> dict[str, Any] | None:
        fields: dict[str, Any] = {}
        if role is not None:
            fields["role"] = role
        if display_name is not None:
            fields["display_name"] = display_name
        if enabled is not None:
            fields["enabled"] = 1 if enabled else 0
        if email is not None:
            fields["email"] = email
        if admin_ai is not None:
            fields["admin_ai"] = 1 if admin_ai else 0
        if not fields:
            return self.get_user(username)
        assignments = ", ".join(f"{column} = ?" for column in fields)
        with self._lock:
            cursor = self._conn.execute(
                f"UPDATE users SET {assignments} WHERE username = ?",
                [*fields.values(), username],
            )
            self._conn.commit()
            if not cursor.rowcount:
                return None
        return self.get_user(username)

    def delete_user(self, username: str) -> bool:
        """删除账号并清理其主机归属与个人 AI 配置；管理员账号不可删除。"""
        with self._lock:
            cursor = self._conn.execute("DELETE FROM users WHERE username = ?", (username,))
            self._conn.execute("DELETE FROM user_hosts WHERE username = ?", (username,))
            self._conn.execute("DELETE FROM user_ai_configs WHERE username = ?", (username,))
            self._conn.commit()
        return cursor.rowcount > 0


    def get_user_ai_config(self, username: str) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT config FROM user_ai_configs WHERE username = ?", (username,)
            ).fetchone()
        if not row:
            return {}
        try:
            data = json.loads(row["config"] or "{}")
            return data if isinstance(data, dict) else {}
        except (TypeError, ValueError):
            return {}

    def save_user_ai_config(self, username: str, config: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO user_ai_configs (username, config, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(username) DO UPDATE SET config = excluded.config, updated_at = excluded.updated_at",
                (username, json.dumps(config or {}, ensure_ascii=False), datetime.now(timezone.utc).isoformat()),
            )
            self._conn.commit()

    def delete_user_ai_config(self, username: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM user_ai_configs WHERE username = ?", (username,))
            self._conn.commit()

    def user_hosts(self, username: str) -> list[str]:
        """读取分配给某个账号的主机名列表（用于限定其数据可见范围）。"""
        with self._lock:
            rows = self._conn.execute(
                "SELECT hostname FROM user_hosts WHERE username = ? ORDER BY hostname",
                (username,),
            ).fetchall()
        return [row["hostname"] for row in rows]

    def set_user_hosts(self, username: str, hostnames: list[str]) -> list[str]:
        cleaned: list[str] = []
        for raw in hostnames or []:
            name = str(raw).strip()
            if name and name not in cleaned:
                cleaned.append(name)
        with self._lock:
            self._conn.execute("DELETE FROM user_hosts WHERE username = ?", (username,))
            now = datetime.now(timezone.utc).isoformat()
            self._conn.executemany(
                "INSERT INTO user_hosts (username, hostname, created_at) VALUES (?, ?, ?)",
                [(username, name, now) for name in cleaned],
            )
            self._conn.commit()
        return cleaned

    def change_password(self, username: str, old_password: str, new_password: str) -> bool:
        user = self.authenticate(username, old_password)
        if not user:
            return False
        return self.set_password(username, new_password, must_change=False)

    def set_password(self, username: str, new_password: str, must_change: bool) -> bool:
        """直接重置密码并递增 token_version，使该账号此前签发的 JWT 立即失效。"""
        with self._lock:
            cursor = self._conn.execute(
                "UPDATE users SET password_hash = ?, must_change = ?, "
                "token_version = token_version + 1 WHERE username = ?",
                (hash_password(new_password), 1 if must_change else 0, username),
            )
            self._conn.commit()
            return cursor.rowcount > 0

    def token_version(self, username: str) -> int | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT token_version FROM users WHERE username = ?", (username,)
            ).fetchone()
        return None if row is None else int(row["token_version"])

    def role_of(self, username: str) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT role FROM users WHERE username = ?", (username,)
            ).fetchone()
        return (row["role"] or "operator") if row else None

    def is_enabled(self, username: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT enabled FROM users WHERE username = ?", (username,)
            ).fetchone()
        return bool(row and row["enabled"])

    def must_change_password(self, username: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT must_change FROM users WHERE username = ?", (username,)
            ).fetchone()
        return bool(row["must_change"]) if row else False


    def get_jwt_secret(self) -> str:
        secret = self.get_value("jwt_secret")
        if isinstance(secret, str) and secret:
            return secret
        secret = secrets.token_urlsafe(48)
        self.set_value("jwt_secret", secret)
        return secret


    def issue_token(self, username: str) -> tuple[str, datetime]:
        """签发 JWT，返回 (令牌, 过期时间)；ver 用于改密后使旧令牌失效，mc 让服务端强制首次登录改密。"""
        secret = settings.jwt_secret or self.get_jwt_secret()
        expires_at = datetime.now(timezone.utc) + timedelta(hours=settings.token_expire_hours)
        payload = {
            "sub": username,
            "exp": expires_at,
            "iat": datetime.now(timezone.utc),
            "ver": self.token_version(username) or 0,
            "mc": self.must_change_password(username),
            "role": self.role_of(username) or "operator",
        }
        return jwt.encode(payload, secret, algorithm="HS256"), expires_at

    def decode_token(self, token: str) -> dict[str, Any] | None:
        try:
            secret = settings.jwt_secret or self.get_jwt_secret()
            return jwt.decode(token, secret, algorithms=["HS256"])
        except jwt.PyJWTError:
            return None

    def verify_token(self, token: str) -> str | None:
        payload = self.decode_token(token)
        if not payload:
            return None
        username = payload.get("sub")
        if not isinstance(username, str):
            return None
        current = self.token_version(username)
        if current is None:
            return None
        if int(payload.get("ver", 0)) != current:
            return None
        if not self.is_enabled(username):
            return None
        return username


    def get_value(self, key: str, default: Any = None) -> Any:
        with self._lock:
            row = self._conn.execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
        if not row:
            return default
        try:
            return json.loads(row["value"])
        except json.JSONDecodeError:
            return default

    def set_value(self, key: str, value: Any) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO kv (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, json.dumps(value, ensure_ascii=False)),
            )
            self._conn.commit()

    # ---------------- 加密上报信封完整性记录 ----------------

    def record_ingest_envelope(self, record: dict[str, Any]) -> int:
        """保存一次加密上报的四份哈希与校验结果，供事后审计追溯。"""
        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO ingest_envelopes "
                "(received_at, agent_id, kid, nonce_id, ts, h_plain, h_cipher, h_recv, h_dec, "
                " cipher_hash_ok, plain_hash_ok, accepted, alerts, status, error) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    datetime.now(timezone.utc).isoformat(),
                    str(record.get("agent_id") or ""),
                    str(record.get("kid") or ""),
                    str(record.get("nonce_id") or ""),
                    int(record.get("ts") or 0),
                    str(record.get("h_plain") or ""),
                    str(record.get("h_cipher") or ""),
                    str(record.get("h_recv") or ""),
                    str(record.get("h_dec") or ""),
                    1 if record.get("cipher_hash_ok") else 0,
                    1 if record.get("plain_hash_ok") else 0,
                    int(record.get("accepted") or 0),
                    int(record.get("alerts") or 0),
                    str(record.get("status") or "ok"),
                    str(record.get("error") or ""),
                ),
            )
            self._conn.commit()
            return int(cursor.lastrowid)

    def recent_ingest_envelopes(self, limit: int = 100) -> list[dict[str, Any]]:
        """最近的信封完整性记录（最新在前）。"""
        limit = max(1, min(int(limit), 1000))
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM ingest_envelopes ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

    def ingest_envelope_stats(self, days: int = 7) -> dict[str, Any]:
        """近 N 天加密上报统计：成功/失败/哈希不匹配次数。"""
        since = (datetime.now(timezone.utc) - timedelta(days=max(1, int(days)))).isoformat()
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) total, "
                "SUM(CASE WHEN status = 'ok' THEN 1 ELSE 0 END) ok, "
                "SUM(CASE WHEN status != 'ok' THEN 1 ELSE 0 END) failed, "
                "SUM(CASE WHEN cipher_hash_ok = 0 THEN 1 ELSE 0 END) cipher_mismatch, "
                "SUM(CASE WHEN plain_hash_ok = 0 THEN 1 ELSE 0 END) plain_mismatch, "
                "COALESCE(SUM(accepted), 0) events "
                "FROM ingest_envelopes WHERE received_at >= ?",
                (since,),
            ).fetchone()
        return {
            "days": int(days),
            "total": int(row["total"] or 0),
            "ok": int(row["ok"] or 0),
            "failed": int(row["failed"] or 0),
            "cipher_mismatch": int(row["cipher_mismatch"] or 0),
            "plain_mismatch": int(row["plain_mismatch"] or 0),
            "events": int(row["events"] or 0),
        }


    def get_host_firewall_provider(self, hostname: str) -> str | None:
        host = str(hostname or "").strip()
        if not host:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT provider FROM host_firewall_settings WHERE hostname = ?", (host,)
            ).fetchone()
        return str(row["provider"]) if row and row["provider"] else None

    def host_firewall_providers(self) -> dict[str, str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT hostname, provider FROM host_firewall_settings"
            ).fetchall()
        return {row["hostname"]: row["provider"] for row in rows if row["provider"]}

    def set_host_firewall_provider(self, hostname: str, provider: str, updated_by: str | None = None) -> str:
        """保存主机负责人选择的防火墙实现（auto 表示由 Agent 自选）；优先于全局默认。"""
        host = str(hostname or "").strip()
        if not host:
            raise ValueError("主机名不能为空")
        with self._lock:
            self._conn.execute(
                "INSERT INTO host_firewall_settings (hostname, provider, updated_by, updated_at) "
                "VALUES (?, ?, ?, ?) ON CONFLICT(hostname) DO UPDATE SET "
                "provider = excluded.provider, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
                (host, provider, updated_by, datetime.now(timezone.utc).isoformat()),
            )
            self._conn.commit()
        return provider


    def upsert_firewall_ban(
        self,
        ip: str,
        *,
        hostname: str = "",
        agent_id: str = "",
        command_id: str = "",
        rule_id: str | None = None,
        alert_id: str | None = None,
        reason: str,
        provider: str,
        operator: str,
        dry_run: bool,
        expires_at: str | None,
    ) -> dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            row = self._conn.execute(
                "SELECT id, created_at FROM firewall_bans "
                "WHERE ip = ? AND hostname = ? AND removed_at IS NULL ORDER BY id DESC LIMIT 1",
                (ip, hostname),
            ).fetchone()
            if row:
                self._conn.execute(
                    "UPDATE firewall_bans SET expires_at = ?, reason = ?, provider = ?, "
                    "operator = ?, dry_run = ?, agent_id = ?, command_id = ? WHERE id = ?",
                    (
                        expires_at,
                        reason,
                        provider,
                        operator,
                        1 if dry_run else 0,
                        agent_id,
                        command_id,
                        row["id"],
                    ),
                )
                self._conn.commit()
                return {
                    "id": row["id"],
                    "ip": ip,
                    "hostname": hostname,
                    "created_at": row["created_at"],
                    "renewed": True,
                }
            cursor = self._conn.execute(
                "INSERT INTO firewall_bans (ip, hostname, agent_id, command_id, rule_id, alert_id, "
                "reason, provider, operator, dry_run, created_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    ip,
                    hostname,
                    agent_id,
                    command_id,
                    rule_id,
                    alert_id,
                    reason,
                    provider,
                    operator,
                    1 if dry_run else 0,
                    now,
                    expires_at,
                ),
            )
            self._conn.commit()
            return {
                "id": int(cursor.lastrowid or 0),
                "ip": ip,
                "hostname": hostname,
                "created_at": now,
                "renewed": False,
            }

    def active_firewall_bans(self, hostname: str | None = None) -> list[dict[str, Any]]:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            if hostname:
                rows = self._conn.execute(
                    "SELECT * FROM firewall_bans WHERE removed_at IS NULL "
                    "AND (expires_at IS NULL OR expires_at > ?) AND hostname = ? ORDER BY id DESC",
                    (now, hostname),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM firewall_bans WHERE removed_at IS NULL "
                    "AND (expires_at IS NULL OR expires_at > ?) ORDER BY id DESC",
                    (now,),
                ).fetchall()
        return [dict(row) for row in rows]

    def firewall_ban_history(
        self, limit: int = 100, hostname: str | None = None
    ) -> list[dict[str, Any]]:
        limit = max(1, int(limit))
        with self._lock:
            if hostname:
                rows = self._conn.execute(
                    "SELECT * FROM firewall_bans WHERE hostname = ? ORDER BY id DESC LIMIT ?",
                    (hostname, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM firewall_bans ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
        return [dict(row) for row in rows]

    def due_firewall_bans(self) -> list[dict[str, Any]]:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM firewall_bans WHERE removed_at IS NULL "
                "AND expires_at IS NOT NULL AND expires_at <= ?",
                (now,),
            ).fetchall()
        return [dict(row) for row in rows]

    def close_firewall_ban(self, ip: str, reason: str, hostname: str | None = None) -> int:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            if hostname is not None:
                cursor = self._conn.execute(
                    "UPDATE firewall_bans SET removed_at = ?, remove_reason = ? "
                    "WHERE ip = ? AND hostname = ? AND removed_at IS NULL",
                    (now, reason, ip, hostname),
                )
            else:
                cursor = self._conn.execute(
                    "UPDATE firewall_bans SET removed_at = ?, remove_reason = ? "
                    "WHERE ip = ? AND removed_at IS NULL",
                    (now, reason, ip),
                )
            self._conn.commit()
            return cursor.rowcount

    def count_firewall_bans(self, operator: str | None = None) -> int:
        with self._lock:
            if operator is None:
                row = self._conn.execute("SELECT COUNT(*) AS c FROM firewall_bans").fetchone()
            else:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS c FROM firewall_bans WHERE operator = ?", (operator,)
                ).fetchone()
        return int(row["c"]) if row else 0


    def register_agent(
        self,
        agent_id: str,
        hostname: str,
        *,
        version: str = "",
        platform: str = "",
        capabilities: list[str] | None = None,
        firewalls: list[str] | None = None,
        privileged: bool = False,
        ip: str = "",
        assets: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            row = self._conn.execute(
                "SELECT registered_at FROM agents WHERE agent_id = ?", (agent_id,)
            ).fetchone()
            registered_at = row["registered_at"] if row else now
            self._conn.execute(
                "INSERT INTO agents (agent_id, hostname, version, platform, capabilities, "
                "firewalls, privileged, ip, last_seen, registered_at, assets) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(agent_id) DO UPDATE SET hostname=excluded.hostname, "
                "version=excluded.version, platform=excluded.platform, "
                "capabilities=excluded.capabilities, firewalls=excluded.firewalls, "
                "privileged=excluded.privileged, ip=excluded.ip, last_seen=excluded.last_seen, "
                "assets=CASE WHEN excluded.assets != '{}' THEN excluded.assets ELSE agents.assets END",
                (
                    agent_id,
                    hostname,
                    version,
                    platform,
                    json.dumps(list(capabilities or []), ensure_ascii=False),
                    json.dumps(list(firewalls or []), ensure_ascii=False),
                    1 if privileged else 0,
                    ip,
                    now,
                    registered_at,
                    json.dumps(assets or {}, ensure_ascii=False),
                ),
            )
            self._conn.commit()
        return self.get_agent(agent_id) or {}

    @staticmethod
    def _agent_view(row: Any) -> dict[str, Any]:
        item = dict(row)
        for key in ("capabilities", "firewalls"):
            try:
                item[key] = json.loads(item.get(key) or "[]")
            except (TypeError, ValueError):
                item[key] = []
        for key in ("assets", "config"):
            try:
                item[key] = json.loads(item.get(key) or "{}")
            except (TypeError, ValueError):
                item[key] = {}
        item["privileged"] = bool(item.get("privileged"))
        return item

    def set_agent_config(self, agent_id: str, config: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT config_version FROM agents WHERE agent_id = ?", (agent_id,)
            ).fetchone()
            if not row:
                raise ValueError("Agent 不存在")
            version = int(row["config_version"] or 0) + 1
            self._conn.execute(
                "UPDATE agents SET config = ?, config_version = ? WHERE agent_id = ?",
                (json.dumps(config or {}, ensure_ascii=False), version, agent_id),
            )
            self._conn.commit()
        return self.get_agent(agent_id) or {}

    def clear_agent_config(self, agent_id: str) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT config_version FROM agents WHERE agent_id = ?", (agent_id,)
            ).fetchone()
            if not row:
                raise ValueError("Agent 不存在")
            version = int(row["config_version"] or 0) + 1
            self._conn.execute(
                "UPDATE agents SET config = '{}', config_version = ? WHERE agent_id = ?",
                (version, agent_id),
            )
            self._conn.commit()
        return self.get_agent(agent_id) or {}

    def get_agent(self, agent_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM agents WHERE agent_id = ?", (agent_id,)
            ).fetchone()
        return self._agent_view(row) if row else None

    def list_agents(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM agents ORDER BY last_seen DESC").fetchall()
        return [self._agent_view(row) for row in rows]

    def agent_for_host(self, hostname: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM agents WHERE hostname = ? ORDER BY last_seen DESC LIMIT 1",
                (hostname,),
            ).fetchone()
        return self._agent_view(row) if row else None

    @staticmethod
    def _command_view(row: Any) -> dict[str, Any]:
        item = dict(row)
        try:
            item["params"] = json.loads(item.get("params") or "{}")
        except (TypeError, ValueError):
            item["params"] = {}
        if item.get("result"):
            try:
                item["result"] = json.loads(item["result"])
            except (TypeError, ValueError):
                pass
        return item

    def enqueue_agent_command(
        self,
        agent_id: str,
        hostname: str,
        action: str,
        params: dict[str, Any] | None = None,
        issued_by: str | None = None,
    ) -> dict[str, Any]:
        cmd_id = secrets.token_hex(12)
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                "INSERT INTO agent_commands (id, agent_id, hostname, action, params, status, "
                "issued_by, issued_at) VALUES (?,?,?,?,?,?,?,?)",
                (
                    cmd_id,
                    agent_id,
                    hostname,
                    action,
                    json.dumps(params or {}, ensure_ascii=False),
                    "pending",
                    issued_by,
                    now,
                ),
            )
            self._conn.commit()
        return self.get_agent_command(cmd_id) or {}

    def get_agent_command(self, cmd_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM agent_commands WHERE id = ?", (cmd_id,)
            ).fetchone()
        return self._command_view(row) if row else None

    def pending_agent_commands(self, agent_id: str, limit: int = 20) -> list[dict[str, Any]]:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM agent_commands WHERE agent_id = ? AND status = 'pending' "
                "ORDER BY issued_at ASC LIMIT ?",
                (agent_id, limit),
            ).fetchall()
            for row in rows:
                self._conn.execute(
                    "UPDATE agent_commands SET status = 'delivered', dispatched_at = ? "
                    "WHERE id = ? AND status = 'pending'",
                    (now, row["id"]),
                )
            self._conn.commit()
            rows = self._conn.execute(
                "SELECT * FROM agent_commands WHERE agent_id = ? AND status = 'delivered' "
                "AND dispatched_at = ? ORDER BY issued_at ASC",
                (agent_id, now),
            ).fetchall()
        return [self._command_view(row) for row in rows]

    def finish_agent_command(
        self, cmd_id: str, agent_id: str, status: str, result: dict[str, Any]
    ) -> dict[str, Any] | None:
        if status not in ("done", "failed"):
            status = "failed"
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            row = self._conn.execute(
                "SELECT agent_id FROM agent_commands WHERE id = ?", (cmd_id,)
            ).fetchone()
            if not row or row["agent_id"] != agent_id:
                return None
            self._conn.execute(
                "UPDATE agent_commands SET status = ?, result = ?, done_at = ? WHERE id = ?",
                (status, json.dumps(result or {}, ensure_ascii=False), now, cmd_id),
            )
            self._conn.commit()
        return self.get_agent_command(cmd_id)

    def list_agent_commands(
        self, hostname: str | None = None, limit: int = 100, include_result: bool = True
    ) -> list[dict[str, Any]]:
        limit = max(1, int(limit))
        with self._lock:
            if hostname:
                rows = self._conn.execute(
                    "SELECT * FROM agent_commands WHERE hostname = ? "
                    "ORDER BY issued_at DESC LIMIT ?",
                    (hostname, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM agent_commands ORDER BY issued_at DESC LIMIT ?", (limit,)
                ).fetchall()
        return [self._command_view(row) for row in rows]


    def set_host_owner(self, hostname: str, owner: str | None) -> str | None:
        """把主机责任人同步到用户-主机归属表；普通文本或空值则保持现有手工分配不变。"""
        host = str(hostname or "").strip()
        if not host:
            return None
        name = str(owner or "").strip()
        bound: str | None = None
        if name:
            with self._lock:
                row = self._conn.execute(
                    "SELECT username FROM users WHERE username = ?", (name,)
                ).fetchone()
            if row:
                bound = row["username"]
        if not bound:
            return None
        with self._lock:
            self._conn.execute("DELETE FROM user_hosts WHERE hostname = ?", (host,))
            self._conn.execute(
                "INSERT INTO user_hosts (username, hostname, created_at) VALUES (?, ?, ?)",
                (bound, host, datetime.now(timezone.utc).isoformat()),
            )
            self._conn.commit()
        return bound

    def host_owners(self) -> dict[str, str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT hostname, username FROM user_hosts ORDER BY hostname"
            ).fetchall()
        return {row["hostname"]: row["username"] for row in rows}

    def email_for_host(self, hostname: str) -> list[str]:
        name = str(hostname or "").strip()
        if not name:
            return []
        with self._lock:
            rows = self._conn.execute(
                "SELECT u.email FROM user_hosts h JOIN users u ON u.username = h.username "
                "WHERE h.hostname = ? AND u.enabled = 1 AND IFNULL(u.email, '') != ''",
                (name,),
            ).fetchall()
        return [str(row["email"]).strip() for row in rows if str(row["email"] or "").strip()]

    def get_settings_overrides(self) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute("SELECT key, value FROM kv").fetchall()
        result: dict[str, Any] = {}
        for row in rows:
            if row["key"] in EDITABLE_SETTINGS:
                try:
                    result[row["key"]] = json.loads(row["value"])
                except json.JSONDecodeError:
                    continue
        return result
