"""SQLite 存储层：零外部依赖的轻量实现，用于替代 Elasticsearch 降低服务器负载。

设计要点：
1. 只使用标准库 sqlite3，无需额外服务与 JVM，常驻内存仅几 MB，适合 1-2 GB 内存的小服务器；
2. 对外暴露与 ESStorage 完全一致的方法签名与返回结构，上层 API、管道与前端无需改动；
3. 内部查询翻译委托给 `QueryTranslator`（见 sqlite_query.py），表结构委托给 sqlite_schema.py；
4. 所有 SQL 值均使用参数绑定，列名来自白名单映射，避免注入。
"""
from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .sqlite_schema import (
    ALERT_SAMPLE_LIMIT,
    ALERT_COLUMNS,
    LOG_COLUMNS,
    alert_row_values,
    chunked,
    init_schema,
    log_row_values,
)
from .sqlite_query import QueryTranslator

logger = logging.getLogger(__name__)

# 公开 API + 向后兼容别名（供 __all__ 声明，同时消除“导入未使用”告警）
__all__ = [
    "SQLiteStorage",
    "QueryTranslator",
    "FIELD_MAP",
    "TIME_FIELDS",
    "_alert_row_values",
    "_chunked",
    "_log_row_values",
    "_row_to_log",
    "_translate_query",
]

# ---------------- 向后兼容别名 ----------------
# 实现已拆分到 sqlite_schema / sqlite_query，这里保留原来的私有名，
# 避免既有调用方与测试需要同步修改。
from .sqlite_schema import FIELD_MAP, TIME_FIELDS  # noqa: E402,F401
from .sqlite_schema import alert_row_values as _alert_row_values  # noqa: E402,F401
from .sqlite_schema import chunked as _chunked  # noqa: E402,F401
from .sqlite_schema import log_row_values as _log_row_values  # noqa: E402,F401
from .sqlite_schema import row_to_log as _row_to_log  # noqa: E402,F401
from .sqlite_query import translate_query as _translate_query  # noqa: E402,F401


class SQLiteStorage:
    """基于 SQLite 的日志与告警存储，接口与 ESStorage 保持一致。

    内部将查询翻译委托给 ``QueryTranslator``，表结构管理委托给 ``sqlite_schema``。
    """

    def __init__(self, path: str, prefix: str = "siem", retention_days: int = 30) -> None:
        self.prefix = prefix
        self.retention_days = retention_days
        self.path = Path(path)
        if str(self.path.parent) not in ("", "."):
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        init_schema(self._conn)
        self._query = QueryTranslator(self._conn, self.prefix)

    # ---------------- 内部工具 ----------------

    async def _run_in_thread(self, func, *args) -> Any:
        """在线程中加锁执行同步数据库操作，避免阻塞事件循环。

        SQLite 的单连接写入必须串行化，因此统一在这里持锁；
        所有 ``*_sync`` 方法都只做纯同步计算，不自行加锁。
        """
        def runner() -> Any:
            with self._lock:
                return func(*args)
        return await asyncio.to_thread(runner)

    @property
    def alert_index(self) -> str:
        return f"{self.prefix}-alerts"

    @property
    def log_index_pattern(self) -> str:
        return f"{self.prefix}-logs-*"

    def log_index_for(self, ts: datetime | None = None) -> str:
        ts = ts or datetime.now(timezone.utc)
        return f"{self.prefix}-logs-{ts.strftime('%Y.%m.%d')}"

    # ---------------- 生命周期 ----------------

    async def ping(self) -> bool:
        return True

    async def close(self) -> None:
        await self._run_in_thread(self._conn.close)

    async def ensure_indices(self) -> None:
        await self._run_in_thread(init_schema, self._conn)

    # ---------------- 写入 ----------------

    async def bulk_index_logs(self, docs: list[tuple[str, dict[str, Any]]]) -> int:
        if not docs:
            return 0
        rows = [log_row_values(doc) for _, doc in docs]
        return await self._run_in_thread(self._bulk_index_logs_sync, rows)

    def _bulk_index_logs_sync(self, rows: list[tuple[Any, ...]]) -> int:
        placeholders = ",".join("?" * len(LOG_COLUMNS))
        columns = ",".join(LOG_COLUMNS)
        self._conn.executemany(
            f"INSERT INTO logs ({columns}) VALUES ({placeholders})", rows
        )
        self._conn.commit()
        return len(rows)

    # ---------------- 上传批次与删除 ----------------

    async def record_upload_batch(self, meta: dict[str, Any]) -> str:
        return await self._run_in_thread(self._record_upload_batch_sync, meta)

    def _record_upload_batch_sync(self, meta: dict[str, Any]) -> str:
        batch_id = meta["batch_id"]
        self._conn.execute(
            "INSERT OR REPLACE INTO upload_batches "
            "(batch_id, filename, host, source_type, total, accepted, alerts, "
            " size_bytes, note, created_at, created_at_epoch) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                batch_id, meta.get("filename"), meta.get("host"), meta.get("source_type"),
                int(meta.get("total") or 0), int(meta.get("accepted") or 0),
                int(meta.get("alerts") or 0), int(meta.get("size_bytes") or 0),
                meta.get("note"), meta.get("created_at"), int(meta.get("created_at_epoch") or 0),
            ),
        )
        self._conn.commit()
        return batch_id

    async def list_upload_batches(
        self, page: int = 1, size: int = 20, hostnames: list[str] | None = None
    ) -> dict[str, Any]:
        return await self._run_in_thread(self._list_upload_batches_sync, page, size, hostnames)

    def _list_upload_batches_sync(
        self, page: int, size: int, hostnames: list[str] | None = None
    ) -> dict[str, Any]:
        scope_sql = ""
        scope_params: list[Any] = []
        if hostnames is not None:
            if not hostnames:
                scope_sql = " WHERE 1=0"
            else:
                scope_sql = f" WHERE host IN ({','.join('?' * len(hostnames))})"
                scope_params = list(hostnames)
        total = int(
            self._conn.execute("SELECT COUNT(*) FROM upload_batches" + scope_sql, scope_params).fetchone()[0]
        )
        rows = self._conn.execute(
            "SELECT * FROM upload_batches" + scope_sql +
            " ORDER BY created_at_epoch DESC LIMIT ? OFFSET ?",
            [*scope_params, size, max(0, (page - 1) * size)],
        ).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["current"] = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM logs WHERE batch_id = ?", [row["batch_id"]]
                ).fetchone()[0]
            )
            items.append(item)
        return {"total": total, "items": items}

    async def delete_upload_batch(self, batch_id: str) -> int:
        return await self._run_in_thread(self._delete_upload_batch_sync, batch_id)

    def _delete_upload_batch_sync(self, batch_id: str) -> int:
        cursor = self._conn.execute("DELETE FROM logs WHERE batch_id = ?", [batch_id])
        removed = cursor.rowcount or 0
        self._conn.execute("DELETE FROM upload_batches WHERE batch_id = ?", [batch_id])
        self._conn.commit()
        return removed

    async def delete_log(self, log_id: str) -> bool:
        return await self._run_in_thread(self._delete_log_sync, log_id)

    def _delete_log_sync(self, log_id: str) -> bool:
        try:
            numeric_id = int(log_id)
        except (TypeError, ValueError):
            return False
        cursor = self._conn.execute("DELETE FROM logs WHERE id = ?", [numeric_id])
        self._conn.commit()
        return (cursor.rowcount or 0) > 0

    async def delete_logs(self, log_ids: list[str]) -> int:
        return await self._run_in_thread(self._delete_logs_sync, log_ids)

    def _delete_logs_sync(self, log_ids: list[str]) -> int:
        numeric_ids: list[int] = []
        for log_id in log_ids:
            try:
                numeric_ids.append(int(log_id))
            except (TypeError, ValueError):
                continue
        if not numeric_ids:
            return 0
        removed = 0
        for chunk in chunked(numeric_ids):
            placeholders = ",".join("?" * len(chunk))
            cursor = self._conn.execute(f"DELETE FROM logs WHERE id IN ({placeholders})", chunk)
            removed += cursor.rowcount or 0
        self._conn.commit()
        return removed

    async def purge_logs(self) -> int:
        return await self._run_in_thread(self._purge_logs_sync)

    def _purge_logs_sync(self) -> int:
        removed = int(self._conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0])
        self._conn.execute("DELETE FROM logs")
        self._conn.execute("DELETE FROM upload_batches")
        self._conn.commit()
        return removed

    async def purge_alerts(self) -> int:
        return await self._run_in_thread(self._purge_alerts_sync)

    def _purge_alerts_sync(self) -> int:
        removed = int(self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])
        self._conn.execute("DELETE FROM alerts")
        self._conn.commit()
        return removed

    async def index_alert(self, doc: dict[str, Any], alert_id: str | None = None) -> str:
        new_id = alert_id or uuid.uuid4().hex
        return await self._run_in_thread(self._index_alert_sync, new_id, doc)

    def _index_alert_sync(self, alert_id: str, doc: dict[str, Any]) -> str:
        values = alert_row_values(doc)
        columns = ["id", *ALERT_COLUMNS, "data"]
        params = [alert_id, *[values[c] for c in ALERT_COLUMNS], json.dumps(doc, ensure_ascii=False)]
        placeholders = ",".join("?" * len(columns))
        self._conn.execute(
            f"INSERT OR REPLACE INTO alerts ({','.join(columns)}) VALUES ({placeholders})",
            params,
        )
        self._conn.commit()
        return alert_id

    async def update_alert(self, alert_id: str, doc: dict[str, Any]) -> bool:
        return await self._run_in_thread(self._update_alert_sync, alert_id, doc)

    def _update_alert_sync(self, alert_id: str, doc: dict[str, Any]) -> bool:
        row = self._conn.execute("SELECT data FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            return False
        merged = json.loads(row["data"])
        merged.update(doc)
        values = alert_row_values(merged)
        assignments = ",".join(f"{column} = ?" for column in ALERT_COLUMNS)
        params = [values[c] for c in ALERT_COLUMNS]
        self._conn.execute(
            f"UPDATE alerts SET {assignments}, data = ? WHERE id = ?",
            [*params, json.dumps(merged, ensure_ascii=False), alert_id],
        )
        self._conn.commit()
        return True

    async def increment_alert(
        self, alert_id: str, count: int, last_seen: datetime, sample: dict[str, Any] | None
    ) -> bool:
        return await self._run_in_thread(self._increment_alert_sync, alert_id, count, last_seen, sample)

    def _increment_alert_sync(
        self, alert_id: str, count: int, last_seen: datetime, sample: dict[str, Any] | None
    ) -> bool:
        row = self._conn.execute("SELECT data FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            return False
        doc = json.loads(row["data"])
        doc["count"] = int(doc.get("count", 1)) + count
        stamp = last_seen.isoformat()
        doc["last_seen"] = stamp
        doc["updated_at"] = stamp
        if sample:
            samples = list(doc.get("samples") or [])
            samples.append(sample)
            doc["samples"] = samples[-ALERT_SAMPLE_LIMIT:]
        values = alert_row_values(doc)
        assignments = ",".join(f"{column} = ?" for column in ALERT_COLUMNS)
        params = [values[c] for c in ALERT_COLUMNS]
        self._conn.execute(
            f"UPDATE alerts SET {assignments}, data = ? WHERE id = ?",
            [*params, json.dumps(doc, ensure_ascii=False), alert_id],
        )
        self._conn.commit()
        return True

    # ---------------- 查询（委托 QueryTranslator） ----------------

    async def search(
        self,
        index: str,
        query: dict[str, Any] | None = None,
        sort: list[Any] | None = None,
        page: int = 1,
        size: int = 20,
        aggs: dict[str, Any] | None = None,
        source: list[str] | None = None,
    ) -> dict[str, Any]:
        return await self._run_in_thread(self._query.search_sync, index, query, sort, page, size, aggs)

    async def count(self, index: str, query: dict[str, Any] | None = None) -> int:
        return await self._run_in_thread(self._query.count_sync, index, query)

    async def get_doc(self, index: str, doc_id: str) -> dict[str, Any] | None:
        return await self._run_in_thread(self._query.get_doc_sync, index, doc_id)

    async def update_by_query(
        self, index: str, query: dict[str, Any], script: dict[str, Any]
    ) -> int:
        return await self._run_in_thread(self._update_by_query_sync, index, query, script)

    def _update_by_query_sync(
        self, index: str, query: dict[str, Any], script: dict[str, Any]
    ) -> int:
        if self._query.table_name(index) != "alerts":
            raise ValueError(f"update_by_query 仅支持告警索引，收到：{index}")
        ids = [str(item) for item in (query.get("terms") or {}).get("_id", [])]
        patch = script.get("params") or {}
        if not ids or not patch:
            return 0
        updated = 0
        assignments = ",".join(f"{column} = ?" for column in ALERT_COLUMNS)
        for chunk in chunked(ids):
            placeholders = ",".join("?" * len(chunk))
            rows = self._conn.execute(
                f"SELECT id, data FROM alerts WHERE id IN ({placeholders})", chunk
            ).fetchall()
            for row in rows:
                merged = json.loads(row["data"])
                merged.update(patch)
                values = alert_row_values(merged)
                self._conn.execute(
                    f"UPDATE alerts SET {assignments}, data = ? WHERE id = ?",
                    [*[values[c] for c in ALERT_COLUMNS], json.dumps(merged, ensure_ascii=False), row["id"]],
                )
            updated += len(rows)
        self._conn.commit()
        return updated

    # ---------------- 维护 ----------------

    async def cleanup_old_indices(self) -> list[str]:
        return await self._run_in_thread(self._cleanup_sync)

    def _cleanup_sync(self) -> list[str]:
        if self.retention_days <= 0:
            return []
        cutoff = int((datetime.now(timezone.utc) - timedelta(days=self.retention_days)).timestamp())
        rows = self._conn.execute(
            "SELECT DISTINCT date(ts) AS d FROM logs WHERE ts_epoch < ?", (cutoff,)
        ).fetchall()
        removed = [f"{self.prefix}-logs-{row['d'].replace('-', '.')}" for row in rows if row["d"]]
        cursor = self._conn.execute("DELETE FROM logs WHERE ts_epoch < ?", (cutoff,))
        self._conn.commit()
        if removed:
            logger.info("已清理过期日志 %s 条：%s", cursor.rowcount, ", ".join(removed))
        return removed
