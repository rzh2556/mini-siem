"""资产库：资产实体的持久化存储、筛选分页、统计与「永久忽略」列表。

与 ``system/store.py`` 的取舍不同：资产属于安全运营业务数据，量大、读写频繁、
需要单独备份，所以放在独立的 ``data/ops.db``，而不是与账号配置共用一个库文件，
避免资产增删改与登录鉴权争抢同一把库锁。

线程模型与 ``SystemStore`` 保持一致：单连接 + RLock，且同步操作由调用方
（``api/assets.py``）通过 ``asyncio.to_thread`` 移出事件循环，避免阻塞其它请求。
"""
from __future__ import annotations

import json
import logging
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.utils.side_channel import side_channel

logger = logging.getLogger(__name__)

# 自动发现资产的固定初值：只登记、不猜测
DEFAULT_IMPORTANCE = 3
DEFAULT_ASSET_TYPE = "unknown"
DEFAULT_STATUS = "unknown"

# 允许排序的列：白名单防止把请求参数直接拼进 ORDER BY
SORT_COLUMNS = {
    "hostname": "hostname",
    "importance": "importance",
    "asset_type": "asset_type",
    "department": "department",
    "owner": "owner",
    "status": "status",
    "source": "source",
    "first_seen": "first_seen",
    "last_seen": "last_seen",
    "updated_at": "updated_at",
    "created_at": "created_at",
}
DEFAULT_SORT = "last_seen"

# 可通过 PATCH 批量设置的字段（hostname 不参与批量，避免唯一约束冲突）
BULK_FIELDS = ("asset_type", "importance", "owner", "department", "status")

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS assets (
    -- AUTOINCREMENT 而不是手工算 MAX(id)+1：批量插入时前一行尚未 commit，
    -- 手工取值会让同一批的所有行拿到相同 ID，触发 INSERT OR IGNORE 被静默丢弃。
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname     TEXT NOT NULL,
    display_name TEXT,
    ip           TEXT,
    mac          TEXT,
    os           TEXT,
    asset_type   TEXT NOT NULL DEFAULT 'unknown',
    importance   INTEGER NOT NULL DEFAULT 3,
    owner        TEXT,
    department   TEXT,
    tags         TEXT NOT NULL DEFAULT '[]',
    status       TEXT NOT NULL DEFAULT 'unknown',
    source       TEXT NOT NULL DEFAULT 'manual',
    note         TEXT,
    first_seen   TEXT NOT NULL,
    last_seen    TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ignored_hosts (
    hostname   TEXT PRIMARY KEY,
    note       TEXT,
    operator   TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_logs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         TEXT NOT NULL,
    username   TEXT,
    action     TEXT NOT NULL,
    method     TEXT NOT NULL,
    path       TEXT NOT NULL,
    status     INTEGER NOT NULL,
    domain     TEXT,
    detail     TEXT,
    ip         TEXT,
    user_agent TEXT
);
CREATE TABLE IF NOT EXISTS tickets (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id      TEXT,
    title         TEXT NOT NULL,
    description   TEXT,
    host          TEXT,
    src_ip        TEXT,
    severity      TEXT,
    risk_score    REAL DEFAULT 0,
    priority      TEXT NOT NULL DEFAULT 'medium',
    status        TEXT NOT NULL DEFAULT 'open',
    assignee      TEXT,
    creator       TEXT,
    sla_deadline  TEXT,
    resolution    TEXT,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    closed_at     TEXT
);
CREATE TABLE IF NOT EXISTS ticket_comments (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id  INTEGER NOT NULL,
    author     TEXT,
    action     TEXT NOT NULL DEFAULT 'comment',
    content    TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS iocs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ioc_type   TEXT NOT NULL,
    value      TEXT NOT NULL,
    threat     TEXT NOT NULL DEFAULT 'unknown',
    severity   TEXT NOT NULL DEFAULT 'medium',
    source     TEXT,
    note       TEXT,
    hits       INTEGER NOT NULL DEFAULT 0,
    last_hit   TEXT,
    expires_at TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id      TEXT,
    hostname      TEXT,
    cve_id        TEXT,
    title         TEXT NOT NULL,
    description   TEXT,
    severity      TEXT NOT NULL DEFAULT 'medium',
    cvss          REAL DEFAULT 0,
    status        TEXT NOT NULL DEFAULT 'discovered',
    source        TEXT,
    solution      TEXT,
    discovered_at TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    fixed_at      TEXT,
    verified_at   TEXT
);
CREATE TABLE IF NOT EXISTS compliance_checks (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    baseline   TEXT NOT NULL,
    item_id    TEXT NOT NULL,
    title      TEXT NOT NULL,
    hostname   TEXT,
    status     TEXT NOT NULL DEFAULT 'unknown',
    detail     TEXT,
    checked_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS kb_articles (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    title      TEXT NOT NULL,
    category   TEXT NOT NULL DEFAULT '其他',
    tags       TEXT NOT NULL DEFAULT '[]',
    content    TEXT NOT NULL,
    author     TEXT,
    source     TEXT NOT NULL DEFAULT 'manual',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""

INDEX_SQL = """
CREATE UNIQUE INDEX IF NOT EXISTS idx_assets_hostname ON assets (hostname);
CREATE INDEX IF NOT EXISTS idx_assets_importance ON assets (importance);
CREATE INDEX IF NOT EXISTS idx_assets_type ON assets (asset_type);
CREATE INDEX IF NOT EXISTS idx_assets_department ON assets (department);
CREATE INDEX IF NOT EXISTS idx_assets_source ON assets (source);
CREATE INDEX IF NOT EXISTS idx_assets_last_seen ON assets (last_seen);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs (ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_logs (username);
CREATE INDEX IF NOT EXISTS idx_audit_domain ON audit_logs (domain);
CREATE INDEX IF NOT EXISTS idx_tickets_status ON tickets (status);
CREATE INDEX IF NOT EXISTS idx_tickets_assignee ON tickets (assignee);
CREATE INDEX IF NOT EXISTS idx_tickets_alert ON tickets (alert_id);
CREATE INDEX IF NOT EXISTS idx_tickets_created ON tickets (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ticket_comments ON ticket_comments (ticket_id, id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_iocs_unique ON iocs (ioc_type, value);
CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs (value);
CREATE INDEX IF NOT EXISTS idx_vulns_status ON vulnerabilities (status);
CREATE INDEX IF NOT EXISTS idx_vulns_host ON vulnerabilities (hostname);
CREATE INDEX IF NOT EXISTS idx_vulns_severity ON vulnerabilities (severity);
CREATE INDEX IF NOT EXISTS idx_compliance_host ON compliance_checks (hostname);
CREATE INDEX IF NOT EXISTS idx_compliance_baseline ON compliance_checks (baseline);
CREATE INDEX IF NOT EXISTS idx_kb_category ON kb_articles (category);
"""


def now_iso() -> str:
    """统一的 ISO8601 UTC 时间字符串。"""
    return datetime.now(timezone.utc).isoformat()


def _loads_tags(raw: Any) -> list[str]:
    """把数据库里的 tags 列解析成列表，脏数据一律退化为空列表。"""
    if not raw:
        return []
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return []
    return [str(item) for item in value] if isinstance(value, list) else []


def _chunked(items: list[str], size: int = 500) -> list[list[str]]:
    """把主机名列表分块，避免 `IN (?,...)` 触发 SQLite 的变量个数上限。"""
    return [items[i : i + size] for i in range(0, len(items), size)]


def _row_to_asset(row: sqlite3.Row) -> dict[str, Any]:
    """数据库行 -> 资产字典（tags 还原为列表，id 统一转成字符串）。

    ``id`` 在表里是 INTEGER AUTOINCREMENT，但对外（URL、前端 key、响应模型）
    一律用字符串，与告警 id 的处理方式保持一致。
    """
    item = dict(row)
    item["id"] = str(item["id"])
    item["importance"] = int(item["importance"])
    item["tags"] = _loads_tags(item.get("tags"))
    return item


class AssetStore:
    """资产库访问层。"""

    def __init__(self, path: str) -> None:
        """打开（必要时创建）资产库并初始化表结构。"""
        self.path = Path(path)
        if str(self.path.parent) not in ("", "."):
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        # 与日志库保持一致：WAL 下读写不互相阻塞，busy_timeout 兜住偶发竞争
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        with self._lock:
            self._conn.executescript(SCHEMA_SQL)
            self._conn.executescript(INDEX_SQL)
            self._migrate()
            self._conn.commit()

    def _migrate(self) -> None:
        """把旧版本资产库补齐到当前表结构（只做新增列，幂等）。"""
        columns = {row["name"] for row in self._conn.execute("PRAGMA table_info(assets)")}
        # 为后续字段预留：新增列时按此模式追加，老库升级后不会因缺列报错
        for name, ddl in (
            ("display_name", "ALTER TABLE assets ADD COLUMN display_name TEXT"),
        ):
            if name not in columns:
                self._conn.execute(ddl)
                logger.info("资产库迁移：assets 表新增 %s 列", name)

    def close(self) -> None:
        """关闭数据库连接。"""
        with self._lock:
            self._conn.close()

    @property
    def connection(self) -> sqlite3.Connection:
        """暴露底层连接，供同库的其它业务模块（工单 / 漏洞 / 情报等）复用。"""
        return self._conn

    @property
    def lock(self) -> threading.RLock:
        """暴露写锁，同库模块必须共用同一把锁，否则并发写仍会互相冲突。"""
        return self._lock

    # ---------------- 内存缓存支撑 ----------------

    def known_hostnames(self) -> set[str]:
        """返回全部已知主机名（资产 + 忽略列表），供自动发现预热内存缓存。"""
        with self._lock:
            assets = {
                row["hostname"] for row in self._conn.execute("SELECT hostname FROM assets")
            }
            ignored = {
                row["hostname"] for row in self._conn.execute("SELECT hostname FROM ignored_hosts")
            }
        return assets | ignored

    # ---------------- 自动发现 ----------------

    def create_discovered(
        self,
        hostnames: list[str],
        seen_at: datetime | None = None,
        ignored: set[str] | None = None,
    ) -> list[str]:
        """批量登记自动发现的主机名，返回本次真正新建的主机名列表。

        只登记、不猜测：新建资产的 asset_type 一律 unknown、importance 固定为 3、
        status 一律 unknown，其余属性留空等待人工补录。
        已存在的主机名与忽略列表里的主机名会被静默跳过（``INSERT OR IGNORE``）。
        """
        if not hostnames:
            return []
        stamp = (seen_at or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat()
        with self._lock:
            # 忽略列表以库为准：不依赖调用方传入，避免上层缓存过期时把已忽略的主机建回来
            blocked = {
                row["hostname"] for row in self._conn.execute("SELECT hostname FROM ignored_hosts")
            }
            if ignored:
                blocked |= set(ignored)
            # 先取已有主机名，用于算出「真正新建」的集合（executemany 不返回插入结果）
            existing = {
                row["hostname"] for row in self._conn.execute("SELECT hostname FROM assets")
            }
            targets = [
                hostname
                for hostname in dict.fromkeys(hostnames)
                if hostname and hostname not in blocked and hostname not in existing
            ]
            if not targets:
                return []
            self._conn.executemany(
                "INSERT OR IGNORE INTO assets "
                "(hostname, asset_type, importance, tags, status, source, "
                " first_seen, last_seen, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                [
                    (
                        hostname,
                        DEFAULT_ASSET_TYPE,
                        DEFAULT_IMPORTANCE,
                        "[]",
                        DEFAULT_STATUS,
                        "auto",
                        stamp,
                        stamp,
                        stamp,
                        stamp,
                    )
                    for hostname in targets
                ],
            )
            self._conn.commit()
        logger.info(
            "资产自动发现：新增 %s 台（%s）", len(targets), ", ".join(targets[:10])
        )
        return targets

    def touch(self, hostnames: list[str], seen_at: datetime | None = None) -> None:
        """刷新一批资产的最近活动时间（仅更新 last_seen）。"""
        if not hostnames:
            return
        stamp = (seen_at or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat()
        with self._lock:
            self._conn.executemany(
                "UPDATE assets SET last_seen = ? WHERE hostname = ? AND last_seen < ?",
                [(stamp, host, stamp) for host in dict.fromkeys(hostnames) if host],
            )
            self._conn.commit()

    # ---------------- 查询 ----------------

    def get(self, asset_id: str) -> dict[str, Any] | None:
        """按 ID 读取资产，不存在返回 None。"""
        with self._lock:
            row = self._conn.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone()
        return _row_to_asset(row) if row else None

    def get_by_hostname(self, hostname: str) -> dict[str, Any] | None:
        """按主机名读取资产（日志告警页按 host 反查资产属性时使用）。"""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM assets WHERE hostname = ?", (hostname,)
            ).fetchone()
        return _row_to_asset(row) if row else None

    def importance_map(self, hostnames: list[str]) -> dict[str, int]:
        """批量取一批主机名对应的重要性，供风险评分使用。

        未登记的 host 不会出现在返回值里（调用方按「未登记资产」处理）。
        用 IN 分块查询而不是逐条查：一条告警只涉及一个 host，但批量补算时可能是上千个。
        """
        result: dict[str, int] = {}
        unique = [host for host in dict.fromkeys(hostnames) if host]
        if not unique:
            return result
        with self._lock:
            for chunk in _chunked(unique):
                placeholders = ",".join("?" * len(chunk))
                rows = self._conn.execute(
                    f"SELECT hostname, importance FROM assets WHERE hostname IN ({placeholders})",
                    chunk,
                ).fetchall()
                for row in rows:
                    result[row["hostname"]] = int(row["importance"])
        return result

    def importance_of(self, hostname: str | None) -> int:
        """取单个主机名的重要性；未登记返回 0（代表「不在资产库中」）。"""
        if not hostname:
            return 0
        with self._lock:
            row = self._conn.execute(
                "SELECT importance FROM assets WHERE hostname = ?", (hostname,)
            ).fetchone()
        return int(row["importance"]) if row else 0

    def list(
        self,
        page: int = 1,
        size: int = 20,
        keyword: str | None = None,
        importance: int | None = None,
        asset_type: str | None = None,
        department: str | None = None,
        status: str | None = None,
        source: str | None = None,
        sort: str = DEFAULT_SORT,
        order: str = "desc",
        hostnames: list[str] | None = None,
    ) -> tuple[int, list[dict[str, Any]]]:
        """按条件筛选并分页，返回 (总数, 本页资产列表)。

        ``hostnames`` 为可见范围（None 表示不限）；传入空列表表示无可见资产。
        """
        where, params = self._build_filter(
            keyword=keyword,
            importance=importance,
            asset_type=asset_type,
            department=department,
            status=status,
            source=source,
            hostnames=hostnames,
        )
        column = SORT_COLUMNS.get(sort, SORT_COLUMNS[DEFAULT_SORT])
        direction = "ASC" if str(order).lower() == "asc" else "DESC"
        offset = max(0, (page - 1) * size)
        with self._lock:
            total = int(
                self._conn.execute(
                    f"SELECT COUNT(*) FROM assets WHERE {where}", params
                ).fetchone()[0]
            )
            rows = self._conn.execute(
                f"SELECT * FROM assets WHERE {where} "
                f"ORDER BY {column} {direction}, id DESC LIMIT ? OFFSET ?",
                [*params, size, offset],
            ).fetchall()
        return total, [_row_to_asset(row) for row in rows]

    @staticmethod
    def _build_filter(
        keyword: str | None = None,
        importance: int | None = None,
        asset_type: str | None = None,
        department: str | None = None,
        status: str | None = None,
        source: str | None = None,
        hostnames: list[str] | None = None,
    ) -> tuple[str, list[Any]]:
        """拼装 WHERE 子句：全部走参数绑定，关键词只做 LIKE 转义匹配。"""
        clauses: list[str] = []
        params: list[Any] = []
        if keyword:
            # 关键词同时匹配主机名、显示名、IP 与责任人
            pattern = f"%{keyword.strip()}%"
            clauses.append(
                "(hostname LIKE ? OR IFNULL(display_name, '') LIKE ?"
                " OR IFNULL(ip, '') LIKE ? OR IFNULL(owner, '') LIKE ?)"
            )
            params.extend([pattern] * 4)
        for column, value in (
            ("importance", importance),
            ("asset_type", asset_type),
            ("department", department),
            ("status", status),
            ("source", source),
        ):
            if value is not None and value != "":
                clauses.append(f"{column} = ?")
                params.append(value)
        if hostnames is not None:
            if not hostnames:
                clauses.append("1=0")
            else:
                # hostname 列表可能较长，分批 IN 拼接避免 SQLite 变量上限
                conds: list[str] = []
                for name in hostnames:
                    conds.append("hostname = ?")
                    params.append(name)
                clauses.append("(" + " OR ".join(conds) + ")")
        return (" AND ".join(clauses) if clauses else "1=1"), params

    def stats(self, hostnames: list[str] | None = None) -> dict[str, Any]:
        """资产统计：总数、来源构成、待标注数量与各维度分布。

        hostnames 非 None 时只统计这些主机（空列表表示无可见数据）。
        """
        scope_sql = ""
        scope_params: list[Any] = []
        if hostnames is not None:
            if not hostnames:
                scope_sql = " WHERE 1=0"
            else:
                scope_sql = f" WHERE hostname IN ({','.join('?' * len(hostnames))})"
                scope_params = list(hostnames)
        with self._lock:
            total = int(
                self._conn.execute("SELECT COUNT(*) FROM assets" + scope_sql, scope_params).fetchone()[0]
            )
            by_source = {
                row["source"]: int(row["c"])
                for row in self._conn.execute(
                    "SELECT source, COUNT(*) c FROM assets" + scope_sql + " GROUP BY source",
                    scope_params,
                )
            }
            # 待标注：自动发现且重要性仍是默认值、类型仍是 unknown 的资产
            unannotated_sql = (
                "SELECT COUNT(*) FROM assets WHERE source = 'auto' AND importance = ? AND asset_type = ?"
            )
            unannotated_params = [DEFAULT_IMPORTANCE, DEFAULT_ASSET_TYPE]
            if hostnames is not None:
                if not hostnames:
                    unannotated_sql += " AND 1=0"
                else:
                    unannotated_sql += f" AND hostname IN ({','.join('?' * len(hostnames))})"
                    unannotated_params.extend(hostnames)
            unannotated = int(
                self._conn.execute(unannotated_sql, unannotated_params).fetchone()[0]
            )

            def group(column: str) -> dict[str, int]:
                return {
                    str(row["k"]): int(row["c"])
                    for row in self._conn.execute(
                        f"SELECT {column} k, COUNT(*) c FROM assets" + scope_sql +
                        f" GROUP BY {column} ORDER BY c DESC",
                        scope_params,
                    )
                }

            return {
                "total": total,
                "manual": by_source.get("manual", 0),
                "auto": by_source.get("auto", 0),
                "unannotated": unannotated,
                "by_type": group("asset_type"),
                "by_importance": group("importance"),
                "by_department": group("department"),
                "by_status": group("status"),
            }

    # ---------------- 写入 ----------------

    def create(self, payload: dict[str, Any], source: str = "manual") -> dict[str, Any]:
        """手工新建资产；主机名重复时抛 ValueError（由接口层转 409）。"""
        hostname = str(payload.get("hostname", "")).strip()
        if not hostname:
            raise ValueError("主机名不能为空")
        stamp = now_iso()
        with self._lock:
            if self._conn.execute(
                "SELECT 1 FROM assets WHERE hostname = ?", (hostname,)
            ).fetchone():
                raise ValueError(f"主机名 {hostname} 已存在")
            # 手工新建等同「确认过的资产」，自动从忽略列表移除以保证口径一致
            self._conn.execute("DELETE FROM ignored_hosts WHERE hostname = ?", (hostname,))
            cursor = self._conn.execute(
                "INSERT INTO assets "
                "(hostname, display_name, ip, mac, os, asset_type, importance, owner, "
                " department, tags, status, source, note, first_seen, last_seen, "
                " created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    hostname,
                    payload.get("display_name"),
                    payload.get("ip"),
                    payload.get("mac"),
                    payload.get("os"),
                    payload.get("asset_type") or DEFAULT_ASSET_TYPE,
                    int(payload.get("importance") or DEFAULT_IMPORTANCE),
                    payload.get("owner"),
                    payload.get("department"),
                    json.dumps(payload.get("tags") or [], ensure_ascii=False),
                    payload.get("status") or DEFAULT_STATUS,
                    source,
                    payload.get("note"),
                    payload.get("first_seen") or stamp,
                    payload.get("last_seen") or stamp,
                    stamp,
                    stamp,
                ),
            )
            self._conn.commit()
            asset_id = str(cursor.lastrowid)
        logger.info("新建资产：%s（来源 %s）", hostname, source)
        return self.get(asset_id)  # type: ignore[return-value]

    def update(self, asset_id: str, changes: dict[str, Any]) -> dict[str, Any] | None:
        """按字段增量更新资产，返回更新后的资产；不存在返回 None。"""
        # 只允许更新已知列，避免把请求里的任意键拼进 SQL
        allowed = {
            "hostname", "display_name", "ip", "mac", "os", "asset_type", "importance",
            "owner", "department", "tags", "status", "note",
        }
        fields = {k: v for k, v in changes.items() if k in allowed and v is not None}
        if not fields:
            return self.get(asset_id)
        if "hostname" in fields:
            fields["hostname"] = str(fields["hostname"]).strip()
            if not fields["hostname"]:
                raise ValueError("主机名不能为空")
        if "tags" in fields:
            fields["tags"] = json.dumps(list(fields["tags"]), ensure_ascii=False)
        fields["updated_at"] = now_iso()
        assignments = ", ".join(f"{column} = ?" for column in fields)
        with self._lock:
            if not self._conn.execute("SELECT 1 FROM assets WHERE id = ?", (asset_id,)).fetchone():
                return None
            try:
                self._conn.execute(
                    f"UPDATE assets SET {assignments} WHERE id = ?",
                    [*fields.values(), asset_id],
                )
            except sqlite3.IntegrityError as exc:
                # 唯一索引冲突（改主机名撞上已有资产）
                raise ValueError(f"主机名 {fields.get('hostname')} 已被其它资产占用") from exc
            self._conn.commit()
        return self.get(asset_id)

    def bulk_update(self, ids: list[str], changes: dict[str, Any]) -> int:
        """批量设置字段（只需标注重要性 / 责任人等），返回实际更新条数。"""
        fields = {k: v for k, v in changes.items() if k in BULK_FIELDS and v is not None}
        if not fields or not ids:
            return 0
        fields["updated_at"] = now_iso()
        assignments = ", ".join(f"{column} = ?" for column in fields)
        placeholders = ",".join("?" * len(ids))
        with self._lock:
            cursor = self._conn.execute(
                f"UPDATE assets SET {assignments} WHERE id IN ({placeholders})",
                [*fields.values(), *ids],
            )
            self._conn.commit()
        return cursor.rowcount

    def delete(self, asset_id: str, ignore: bool = True, operator: str | None = None) -> dict[str, Any] | None:
        """删除资产；默认把主机名登记到忽略列表，避免下一次采集又被自动重建。

        返回被删除的资产，不存在返回 None。
        """
        asset = self.get(asset_id)
        if not asset:
            return None
        with self._lock:
            self._conn.execute("DELETE FROM assets WHERE id = ?", (asset_id,))
            if ignore:
                self._conn.execute(
                    "INSERT OR REPLACE INTO ignored_hosts (hostname, note, operator, created_at) "
                    "VALUES (?, ?, ?, ?)",
                    (
                        asset["hostname"],
                        "删除资产时自动登记，可在此列表中解除",
                        operator,
                        now_iso(),
                    ),
                )
            self._conn.commit()
        logger.info("删除资产：%s（%s）", asset["hostname"], "已加入忽略列表" if ignore else "未加入忽略列表")
        return asset

    def delete_many(self, ids: list[str], ignore: bool = True, operator: str | None = None) -> int:
        """批量删除，返回删除条数。"""
        removed = 0
        for asset_id in ids:
            if self.delete(asset_id, ignore=ignore, operator=operator):
                removed += 1
        return removed

    # ---------------- 忽略列表 ----------------

    def list_ignored(self) -> list[dict[str, Any]]:
        """列出全部永久忽略的主机名。"""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM ignored_hosts ORDER BY created_at DESC"
            ).fetchall()
        return [dict(row) for row in rows]

    def add_ignored(self, hostname: str, note: str | None = None, operator: str | None = None) -> None:
        """手动登记忽略项（适用于「还没建过资产但不想采集进来」的主机名）。"""
        hostname = str(hostname).strip()
        if not hostname:
            raise ValueError("主机名不能为空")
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO ignored_hosts (hostname, note, operator, created_at) "
                "VALUES (?, ?, ?, ?)",
                (hostname, note, operator, now_iso()),
            )
            # 同名的已有资产一并移除，否则「忽略」对存量数据不生效
            self._conn.execute("DELETE FROM assets WHERE hostname = ?", (hostname,))
            self._conn.commit()

    def remove_ignored(self, hostname: str) -> bool:
        """解除忽略；解除后下一次采集会重新自动发现该主机。"""
        with self._lock:
            cursor = self._conn.execute("DELETE FROM ignored_hosts WHERE hostname = ?", (hostname,))
            self._conn.commit()
        return cursor.rowcount > 0

    # ---------------- 操作审计 ----------------

    def record_audit(
        self,
        username: str | None,
        action: str,
        method: str,
        path: str,
        status: int,
        domain: str | None = None,
        detail: str | None = None,
        ip: str | None = None,
        user_agent: str | None = None,
    ) -> None:
        """写入一条审计记录（失败只记日志，不能影响业务响应）。"""
        with side_channel("写入审计日志"):
            with self._lock:
                self._conn.execute(
                    "INSERT INTO audit_logs "
                    "(ts, username, action, method, path, status, domain, detail, ip, user_agent) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (
                        now_iso(),
                        username,
                        action,
                        method,
                        path,
                        int(status),
                        domain,
                        detail,
                        ip,
                        (user_agent or "")[:300],
                    ),
                )
                self._conn.commit()

    def query_audit(
        self,
        page: int = 1,
        size: int = 50,
        username: str | None = None,
        domain: str | None = None,
        method: str | None = None,
        keyword: str | None = None,
        since: str | None = None,
    ) -> tuple[int, list[dict[str, Any]]]:
        """分页查询审计记录（从新到旧）。"""
        clauses: list[str] = []
        params: list[Any] = []
        for column, value in (("username", username), ("domain", domain), ("method", method)):
            if value:
                clauses.append(f"{column} = ?")
                params.append(value)
        if keyword:
            pattern = f"%{keyword.strip()}%"
            clauses.append("(path LIKE ? OR IFNULL(detail, '') LIKE ? OR action LIKE ?)")
            params.extend([pattern] * 3)
        if since:
            clauses.append("ts >= ?")
            params.append(since)
        where = " AND ".join(clauses) if clauses else "1=1"
        offset = max(0, (page - 1) * size)
        with self._lock:
            total = int(
                self._conn.execute(
                    f"SELECT COUNT(*) FROM audit_logs WHERE {where}", params
                ).fetchone()[0]
            )
            rows = self._conn.execute(
                f"SELECT * FROM audit_logs WHERE {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                [*params, size, offset],
            ).fetchall()
        return total, [dict(row) for row in rows]

    def purge_audit(self, before: str | None = None) -> int:
        """清理审计记录（默认按保留期），返回删除条数。"""
        with self._lock:
            if before:
                cursor = self._conn.execute("DELETE FROM audit_logs WHERE ts < ?", (before,))
            else:
                cursor = self._conn.execute("DELETE FROM audit_logs")
            self._conn.commit()
        return cursor.rowcount
