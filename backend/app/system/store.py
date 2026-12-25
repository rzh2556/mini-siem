"""系统存储：管理员账号密码、JWT 密钥、运行参数覆盖值。

与业务存储后端（SQLite/ES）无关，始终使用一个独立的小 SQLite 文件，
保证即便业务库换成 Elasticsearch，账号体系也不受影响。
"""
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
    "rules_reload_interval": int,
    "max_upload_mb": int,
    "max_upload_lines": int,
    # 资产自动发现总开关：关闭后日志里新出现的主机名不再自动建资产
    "asset_auto_discovery": bool,
    # 风险量化：时间衰减半衰期与各等级权重（改后只影响新产生的告警）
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
    """使用 PBKDF2-SHA256 对密码加盐哈希，返回可直接落库的字符串。"""
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), PBKDF2_ITERATIONS
    ).hex()
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    """校验明文密码与落库哈希是否匹配，格式非法时直接返回 False。"""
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
    """对不存在的账号也执行一次等价的 PBKDF2 计算，抹平“用户是否存在”的计时差异。

    否则登录接口的响应时间可以区分“用户不存在”（无 KDF）与“密码错误”（有 KDF），
    攻击者可据此枚举管理员用户名。惰性计算并缓存，避免导入期阻塞。
    """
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
    """系统库访问层：账号、键值配置的读写（线程安全的单连接）。"""

    def __init__(self, path: str) -> None:
        """打开（必要时创建）系统库并初始化表结构。"""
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
        """把旧版本系统库补齐到当前表结构（只做新增列，幂等）。

        之前只依赖 ``CREATE TABLE IF NOT EXISTS``，老用户升级后新增字段永远不存在，
        直到某个功能读写它才报 ``no such column``。
        """
        columns = {
            row["name"]
            for row in self._conn.execute("PRAGMA table_info(users)").fetchall()
        }
        if "token_version" not in columns:
            self._conn.execute(
                "ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0"
            )
            logger.info("系统库迁移：users 表新增 token_version 列")
        # 多用户 & 角色（admin / operator / viewer）迁移：老库的管理员账号默认升为 admin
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
        # C/S 拆分：封禁记录按主机/Agent 维度归属（旧记录 hostname 为空，视为旧本机记录）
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
        # Agent 能力扩展：资产/端口上报、远程配置、配置版本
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
        # AI 研判：每人可配置自己的模型 API；分析记录带配置来源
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
        """关闭数据库连接。"""
        with self._lock:
            self._conn.close()

    # ---------------- AI 分析结果 ----------------

    def store_analysis(
        self, alert_id: str, model: str, operator: str, content: str, keep: int = 5,
        config_source: str = "admin",
    ) -> dict[str, Any]:
        """保存一次 AI 分析结果，每条告警只保留最近 ``keep`` 条历史。

        config_source 记录本次用的是个人 API（personal）还是管理员 API（admin）。
        """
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
        """读取某条告警最近一次的分析结果，没有则返回 None。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT created_at, model, operator, content, config_source FROM ai_analyses "
                "WHERE alert_id = ? ORDER BY id DESC LIMIT 1",
                (alert_id,),
            ).fetchone()
        return dict(row) if row else None

    def analysis_history(self, alert_id: str, limit: int = 5) -> list[dict[str, Any]]:
        """读取某条告警的历史分析（从新到旧）。"""
        with self._lock:
            rows = self._conn.execute(
                "SELECT created_at, model, operator, content, config_source FROM ai_analyses "
                "WHERE alert_id = ? ORDER BY id DESC LIMIT ?",
                (alert_id, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def purge_analyses(self, alert_id: str) -> int:
        """删除某条告警的全部分析记录，返回删除条数。"""
        with self._lock:
            cursor = self._conn.execute("DELETE FROM ai_analyses WHERE alert_id = ?", (alert_id,))
            self._conn.commit()
        return cursor.rowcount

    def purge_all_analyses(self) -> int:
        """删除全部分析记录（清空 AI 配置时一并调用），返回删除条数。"""
        with self._lock:
            cursor = self._conn.execute("DELETE FROM ai_analyses")
            self._conn.commit()
        return cursor.rowcount

    # ---------------- 管理员账号 ----------------

    def ensure_admin(self, username: str, password: str, must_change: bool) -> bool:
        """首次启动时创建管理员账号；账号已存在则不处理。返回是否为本次新建。"""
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
        """校验账号密码，成功返回用户信息字典，失败返回 None。

        账号不存在时也执行一次等价的 PBKDF2 计算，使失败路径的耗时一致。
        被停用（enabled=0）的账号即使密码正确也拒绝登录。
        """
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
        """列出全部账号（不含密码哈希），按创建时间排序。"""
        with self._lock:
            rows = self._conn.execute(
                "SELECT username, role, display_name, enabled, must_change, created_at, email, admin_ai "
                "FROM users ORDER BY created_at ASC"
            ).fetchall()
        return [dict(row) for row in rows]

    def get_user(self, username: str) -> dict[str, Any] | None:
        """读取单个账号信息（不含密码哈希）。"""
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
        """管理员创建新账号；返回账号信息。用户名重复时抛 ValueError。"""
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
        """更新账号角色 / 显示名 / 启用状态 / 邮箱 / 可使用管理员 AI；返回更新后的账号。"""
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
        """删除账号并同时清理其主机归属绑定与个人 AI 配置；管理员账号不可删除（由调用方校验）。"""
        with self._lock:
            cursor = self._conn.execute("DELETE FROM users WHERE username = ?", (username,))
            self._conn.execute("DELETE FROM user_hosts WHERE username = ?", (username,))
            self._conn.execute("DELETE FROM user_ai_configs WHERE username = ?", (username,))
            self._conn.commit()
        return cursor.rowcount > 0

    # ---------------- 每个账号自己的 AI 配置 ----------------

    def get_user_ai_config(self, username: str) -> dict[str, Any]:
        """读取某账号的个人 AI 配置（JSON 字典；无配置返回 {}）。"""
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
        """保存某账号的个人 AI 配置（完整替换）。"""
        with self._lock:
            self._conn.execute(
                "INSERT INTO user_ai_configs (username, config, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(username) DO UPDATE SET config = excluded.config, updated_at = excluded.updated_at",
                (username, json.dumps(config or {}, ensure_ascii=False), datetime.now(timezone.utc).isoformat()),
            )
            self._conn.commit()

    def delete_user_ai_config(self, username: str) -> None:
        """清除某账号的个人 AI 配置。"""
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
        """整体替换某账号的主机归属，返回去重并清洗后的最终列表。"""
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
        """凭旧密码修改密码，成功后清除“必须改密”标记。旧密码错误返回 False。"""
        user = self.authenticate(username, old_password)
        if not user:
            return False
        return self.set_password(username, new_password, must_change=False)

    def set_password(self, username: str, new_password: str, must_change: bool) -> bool:
        """直接重置指定账号密码（供命令行重置工具使用，不校验旧密码）。

        同时递增 ``token_version``，让该账号此前签发的所有 JWT 立即失效——
        改密码的常见动机就是令牌泄露，旧令牌能继续用 12 小时等于没改。
        """
        with self._lock:
            cursor = self._conn.execute(
                "UPDATE users SET password_hash = ?, must_change = ?, "
                "token_version = token_version + 1 WHERE username = ?",
                (hash_password(new_password), 1 if must_change else 0, username),
            )
            self._conn.commit()
            return cursor.rowcount > 0

    def token_version(self, username: str) -> int | None:
        """读取账号当前的令牌版本号；账号不存在返回 None。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT token_version FROM users WHERE username = ?", (username,)
            ).fetchone()
        return None if row is None else int(row["token_version"])

    def role_of(self, username: str) -> str | None:
        """读取账号角色（admin / operator / viewer）；账号不存在返回 None。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT role FROM users WHERE username = ?", (username,)
            ).fetchone()
        return (row["role"] or "operator") if row else None

    def is_enabled(self, username: str) -> bool:
        """账号是否存在且处于启用状态。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT enabled FROM users WHERE username = ?", (username,)
            ).fetchone()
        return bool(row and row["enabled"])

    def must_change_password(self, username: str) -> bool:
        """是否仍处于"首次登录必须改密"状态；账号不存在按 False 处理。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT must_change FROM users WHERE username = ?", (username,)
            ).fetchone()
        return bool(row["must_change"]) if row else False

    # ---------------- JWT 密钥 ----------------

    def get_jwt_secret(self) -> str:
        """读取 JWT 签名密钥；不存在则随机生成一个并持久化。"""
        secret = self.get_value("jwt_secret")
        if isinstance(secret, str) and secret:
            return secret
        secret = secrets.token_urlsafe(48)
        self.set_value("jwt_secret", secret)
        return secret

    # ---------------- 登录令牌 ----------------

    def issue_token(self, username: str) -> tuple[str, datetime]:
        """为登录成功的管理员签发 JWT，返回 (令牌, 过期时间)。

        令牌里带 ``ver``（账号的令牌版本）与 ``mc``（是否仍需强制改密）：
        - ``ver`` 用于改密后使旧令牌立即失效；
        - ``mc`` 让服务端也能强制"首次登录必须改密"，而不只是前端弹窗（前端跳过即可绕过）。
        """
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
        """校验签名与有效期，返回完整 claim；失败返回 None。"""
        try:
            secret = settings.jwt_secret or self.get_jwt_secret()
            return jwt.decode(token, secret, algorithms=["HS256"])
        except jwt.PyJWTError:
            return None

    def verify_token(self, token: str) -> str | None:
        """校验 JWT 并返回用户名；过期/伪造/密码已变更的令牌都返回 None。"""
        payload = self.decode_token(token)
        if not payload:
            return None
        username = payload.get("sub")
        if not isinstance(username, str):
            return None
        # 令牌版本必须与账号当前版本一致：改过密码的旧令牌直接失效
        current = self.token_version(username)
        if current is None:
            return None
        if int(payload.get("ver", 0)) != current:
            return None
        # 被停用的账号立即失去所有已签发令牌
        if not self.is_enabled(username):
            return None
        return username

    # ---------------- 键值配置 ----------------

    def get_value(self, key: str, default: Any = None) -> Any:
        """读取一个 JSON 编码的配置值，缺失时返回默认值。"""
        with self._lock:
            row = self._conn.execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
        if not row:
            return default
        try:
            return json.loads(row["value"])
        except json.JSONDecodeError:
            return default

    def set_value(self, key: str, value: Any) -> None:
        """写入一个 JSON 编码的配置值。"""
        with self._lock:
            self._conn.execute(
                "INSERT INTO kv (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, json.dumps(value, ensure_ascii=False)),
            )
            self._conn.commit()

    # ---------------- 每台主机自己的防火墙实现（由该主机负责人配置） ----------------

    def get_host_firewall_provider(self, hostname: str) -> str | None:
        """读取某主机负责人配置的防火墙实现；未配置返回 None（回落到全局默认）。"""
        host = str(hostname or "").strip()
        if not host:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT provider FROM host_firewall_settings WHERE hostname = ?", (host,)
            ).fetchone()
        return str(row["provider"]) if row and row["provider"] else None

    def host_firewall_providers(self) -> dict[str, str]:
        """返回 hostname -> 负责人配置的防火墙实现 的映射。"""
        with self._lock:
            rows = self._conn.execute(
                "SELECT hostname, provider FROM host_firewall_settings"
            ).fetchall()
        return {row["hostname"]: row["provider"] for row in rows if row["provider"]}

    def set_host_firewall_provider(self, hostname: str, provider: str, updated_by: str | None = None) -> str:
        """保存某主机负责人选择的防火墙实现（auto 表示由该主机 Agent 自选）。

        这里的“防火墙实现偏好”按主机维度保存：负责人只能为自己负责的主机设置，
        目录下发指令时优先使用主机偏好，其次才是管理员配置的全局默认。
        """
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

    # ---------------- 防火墙封禁记录（按主机/Agent 维度） ----------------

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
        """记录一次封禁；同主机同 IP 已有生效记录时改为续期，避免一次攻击刷出多条。"""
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
        """返回当前生效的封禁（未解封且未过期），可按主机过滤。"""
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
        """返回最近的封禁记录（含已解封/已过期），可按主机过滤。"""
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
        """返回已到期但还没解封的记录。"""
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM firewall_bans WHERE removed_at IS NULL "
                "AND expires_at IS NOT NULL AND expires_at <= ?",
                (now,),
            ).fetchall()
        return [dict(row) for row in rows]

    def close_firewall_ban(self, ip: str, reason: str, hostname: str | None = None) -> int:
        """把某主机某个 IP 的生效封禁标记为已解封；未指定主机时关闭该 IP 的全部生效记录。"""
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
        """统计封禁记录总条数（可只统计自动封禁，用于限流）。"""
        with self._lock:
            if operator is None:
                row = self._conn.execute("SELECT COUNT(*) AS c FROM firewall_bans").fetchone()
            else:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS c FROM firewall_bans WHERE operator = ?", (operator,)
                ).fetchone()
        return int(row["c"]) if row else 0

    # ---------------- Agent 注册表与指令队列 ----------------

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
        """登记或刷新一台 Agent 的心跳信息（按 agent_id 幂等 upsert）。"""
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
        """设置某 Agent 的远程配置（采集源启停/间隔等），递增配置版本号。"""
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
        """清空远程配置（Agent 回到本地 config.yml）。"""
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
        """读取单个 Agent 记录。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM agents WHERE agent_id = ?", (agent_id,)
            ).fetchone()
        return self._agent_view(row) if row else None

    def list_agents(self) -> list[dict[str, Any]]:
        """列出全部 Agent（按最近心跳倒序）。"""
        with self._lock:
            rows = self._conn.execute("SELECT * FROM agents ORDER BY last_seen DESC").fetchall()
        return [self._agent_view(row) for row in rows]

    def agent_for_host(self, hostname: str) -> dict[str, Any] | None:
        """按主机名找最近心跳的 Agent（一台主机只应有一个 Agent）。"""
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
        """创建一条待执行指令，返回指令记录。"""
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
        """读取单条指令。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM agent_commands WHERE id = ?", (cmd_id,)
            ).fetchone()
        return self._command_view(row) if row else None

    def pending_agent_commands(self, agent_id: str, limit: int = 20) -> list[dict[str, Any]]:
        """取出该 Agent 所有待执行指令并标记为 delivered。"""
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
        """Agent 回报执行结果：把指令置为终态并写入 result。"""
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
        """列出最近指令记录（可按主机过滤）。"""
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

    # ---------------- 资产责任人 ↔ 用户绑定 ----------------

    def set_host_owner(self, hostname: str, owner: str | None) -> str | None:
        """把某主机的责任人同步到「用户-主机」归属表。

        `owner` 若是系统账号的用户名，则该主机的账号绑定会切换到该账号名下（旧绑定被替换）；
        若是普通文本（非系统账号）或为空，则保持现有的手工分配不变（不清空）。
        返回实际绑定的用户名（未绑定返回 None）。
        """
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
        """返回 hostname -> 绑定用户名 的映射（user_hosts 反查）。"""
        with self._lock:
            rows = self._conn.execute(
                "SELECT hostname, username FROM user_hosts ORDER BY hostname"
            ).fetchall()
        return {row["hostname"]: row["username"] for row in rows}

    def email_for_host(self, hostname: str) -> list[str]:
        """返回某主机负责账号（启用且配置了邮箱）的邮箱列表（用于按主机路由告警邮件）。"""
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
        """读取全部受管理的运行参数覆盖值（自动忽略白名单之外的脏数据）。"""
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
