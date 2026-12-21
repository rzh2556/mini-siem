"""SQLite 表结构常量、建表与数据迁移。"""

import logging
from typing import Any, Callable

from app.utils.time import to_epoch

logger = logging.getLogger(__name__)

# 一条告警最多保留的原始样本条数（保留最近的）
ALERT_SAMPLE_LIMIT = 10

# SQLite 默认参数上限分块大小
SQL_VAR_CHUNK = 500

# 时间字段 -> (展示列, 用于比较与聚合的 epoch 列)
TIME_FIELDS: dict[str, tuple[str, str]] = {
    "@timestamp": ("ts", "ts_epoch"),
    "timestamp": ("ts", "ts_epoch"),
    "first_seen": ("first_seen", "first_seen_epoch"),
    "last_seen": ("last_seen", "last_seen_epoch"),
}

# Elasticsearch 字段名 -> SQLite 列名（白名单，未列出的字段不支持过滤）
#
# 说明（命名差异的唯一权威位置）：
# 对外文档结构与前端一律使用 ES 口径的字段名（``user`` / ``@timestamp`` / ``query``），
# 只有 SQLite 的物理列名不同（``user_name`` / ``ts`` / ``query_str``）——
# ``user``、``query`` 在 SQL 里更易与关键字/函数混淆，故加后缀区分。
# 这层映射只存在于本模块：``FIELD_MAP`` 负责「查询条件」的字段名翻译，
# ``log_row_values`` / ``alert_row_values`` 负责写入，
# ``row_to_log`` / ``QueryTranslator.get_doc_sync`` 负责读出还原。
# 上层（pipeline / api / 前端）不应出现任何 ``*_name`` / ``query_str`` 之类的列名。
FIELD_MAP: dict[str, str] = {
    "@timestamp": "ts",
    "timestamp": "ts",
    "host": "host",
    "source_type": "source_type",
    "level": "level",
    "src_ip": "src_ip",
    "dst_ip": "dst_ip",
    "src_port": "src_port",
    "dst_port": "dst_port",
    "user": "user_name",
    "method": "method",
    "url": "url",
    "path": "path",
    "query": "query_str",
    "status_code": "status_code",
    "user_agent": "user_agent",
    "event_id": "event_id",
    "channel": "channel",
    "process": "process_name",
    "command": "command",
    "message": "message",
    "raw": "raw",
    "tags": "tags",
    "matched_rules": "matched_rules",
    "geo.country": "geo_country",
    "geo.country_code": "geo_country_code",
    "geo.city": "geo_city",
    "geo.lat": "geo_lat",
    "geo.lon": "geo_lon",
    "rule_id": "rule_id",
    "rule_name": "rule_name",
    "severity": "severity",
    "status": "status",
    "description": "description",
    "ack_comment": "ack_comment",
    "group_key": "group_key",
    "count": "count",
    "risk_score": "risk_score",
    "risk_level": "risk_level",
    "silenced": "silenced",
    "silence_id": "silence_id",
    "first_seen": "first_seen",
    "last_seen": "last_seen",
    "batch_id": "batch_id",
}

# 日志表列定义（顺序即插入顺序）
LOG_COLUMNS = (
    "ts", "ts_epoch", "host", "source_type", "level",
    "src_ip", "dst_ip", "src_port", "dst_port",
    "user_name", "method", "url", "path", "query_str",
    "status_code", "user_agent", "event_id", "channel", "process_name", "command",
    "message", "raw", "tags", "matched_rules",
    "geo_country", "geo_country_code", "geo_city", "geo_lat", "geo_lon",
    "batch_id",
)

ALERT_COLUMNS = (
    "rule_id", "rule_name", "severity", "status",
    "first_seen", "first_seen_epoch", "last_seen", "last_seen_epoch",
    "count", "group_key", "src_ip", "dst_ip", "host", "user_name",
    "description", "ack_comment",
    "geo_country", "geo_country_code", "geo_city", "geo_lat", "geo_lon",
    "risk_score", "risk_level",
    "silenced", "silence_id",
)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    ts_epoch INTEGER NOT NULL,
    host TEXT, source_type TEXT, level TEXT,
    src_ip TEXT, dst_ip TEXT, src_port INTEGER, dst_port INTEGER,
    user_name TEXT, method TEXT, url TEXT, path TEXT, query_str TEXT,
    status_code INTEGER, user_agent TEXT,
    event_id INTEGER, channel TEXT, process_name TEXT, command TEXT,
    message TEXT, raw TEXT, tags TEXT, matched_rules TEXT,
    geo_country TEXT, geo_country_code TEXT, geo_city TEXT, geo_lat REAL, geo_lon REAL,
    batch_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_logs_ts ON logs(ts_epoch);
CREATE INDEX IF NOT EXISTS idx_logs_src_ip ON logs(src_ip);
CREATE INDEX IF NOT EXISTS idx_logs_host ON logs(host);
CREATE INDEX IF NOT EXISTS idx_logs_source ON logs(source_type);

CREATE TABLE IF NOT EXISTS upload_batches (
    batch_id TEXT PRIMARY KEY,
    filename TEXT, host TEXT, source_type TEXT,
    total INTEGER DEFAULT 0, accepted INTEGER DEFAULT 0, alerts INTEGER DEFAULT 0,
    size_bytes INTEGER DEFAULT 0, note TEXT,
    created_at TEXT, created_at_epoch INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_upload_batches_ts ON upload_batches(created_at_epoch);

CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    rule_id TEXT, rule_name TEXT, severity TEXT, status TEXT,
    first_seen TEXT, first_seen_epoch INTEGER, last_seen TEXT, last_seen_epoch INTEGER,
    count INTEGER DEFAULT 1, group_key TEXT,
    src_ip TEXT, dst_ip TEXT, host TEXT, user_name TEXT,
    description TEXT, ack_comment TEXT,
    geo_country TEXT, geo_country_code TEXT, geo_city TEXT, geo_lat REAL, geo_lon REAL,
    risk_score REAL DEFAULT 0, risk_level TEXT,
    silenced INTEGER DEFAULT 0, silence_id TEXT,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_last_seen ON alerts(last_seen_epoch);
CREATE INDEX IF NOT EXISTS idx_alerts_src_ip ON alerts(src_ip);
"""


def chunked(items: list[Any], size: int = SQL_VAR_CHUNK) -> list[list[Any]]:
    """把列表按固定长度切块，用于 SQL 参数分块绑定。"""
    return [items[i : i + size] for i in range(0, len(items), size)]


def log_row_values(doc: dict[str, Any]) -> tuple[Any, ...]:
    """把日志文档拆解成日志表的列值元组。"""
    ts = doc.get("@timestamp") or doc.get("timestamp")
    geo = doc.get("geo") or {}
    row = {
        "ts": ts,
        "ts_epoch": int(to_epoch(ts)) if ts else 0,
        "host": doc.get("host"),
        "source_type": doc.get("source_type"),
        "level": doc.get("level"),
        "src_ip": doc.get("src_ip"),
        "dst_ip": doc.get("dst_ip"),
        "src_port": doc.get("src_port"),
        "dst_port": doc.get("dst_port"),
        "user_name": doc.get("user"),
        "method": doc.get("method"),
        "url": doc.get("url"),
        "path": doc.get("path"),
        "query_str": doc.get("query"),
        "status_code": doc.get("status_code"),
        "user_agent": doc.get("user_agent"),
        "event_id": doc.get("event_id"),
        "channel": doc.get("channel"),
        "process_name": doc.get("process"),
        "command": doc.get("command"),
        "message": doc.get("message"),
        "raw": doc.get("raw"),
        "tags": ",".join(doc.get("tags") or []),
        "matched_rules": ",".join(doc.get("matched_rules") or []),
        "geo_country": geo.get("country"),
        "geo_country_code": geo.get("country_code"),
        "geo_city": geo.get("city"),
        "geo_lat": geo.get("lat"),
        "geo_lon": geo.get("lon"),
        "batch_id": doc.get("batch_id"),
    }
    return tuple(row[column] for column in LOG_COLUMNS)


def alert_row_values(doc: dict[str, Any]) -> dict[str, Any]:
    """把告警文档中用于索引与过滤的字段提取成字典。"""
    first_seen = doc.get("first_seen")
    last_seen = doc.get("last_seen")
    geo = doc.get("geo") or {}
    return {
        "rule_id": doc.get("rule_id"),
        "rule_name": doc.get("rule_name"),
        "severity": doc.get("severity"),
        "status": doc.get("status"),
        "first_seen": first_seen,
        "first_seen_epoch": int(to_epoch(first_seen)) if first_seen else None,
        "last_seen": last_seen,
        "last_seen_epoch": int(to_epoch(last_seen)) if last_seen else None,
        "count": doc.get("count", 1),
        "group_key": doc.get("group_key"),
        "src_ip": doc.get("src_ip"),
        "dst_ip": doc.get("dst_ip"),
        "host": doc.get("host"),
        "user_name": doc.get("user"),
        "description": doc.get("description"),
        "ack_comment": doc.get("ack_comment"),
        "geo_country": geo.get("country"),
        "geo_country_code": geo.get("country_code"),
        "geo_city": geo.get("city"),
        "geo_lat": geo.get("lat"),
        "geo_lon": geo.get("lon"),
        "risk_score": float(doc.get("risk_score") or 0.0),
        "risk_level": doc.get("risk_level"),
        "silenced": 1 if doc.get("silenced") else 0,
        "silence_id": doc.get("silence_id"),
    }


def row_to_log(row) -> dict[str, Any]:
    """把日志表的一行还原成与 ES _source 一致的文档结构。"""
    doc: dict[str, Any] = {"@timestamp": row["ts"]}
    mapping = {
        "host": "host", "source_type": "source_type", "level": "level",
        "src_ip": "src_ip", "dst_ip": "dst_ip", "src_port": "src_port", "dst_port": "dst_port",
        "user_name": "user", "method": "method", "url": "url", "path": "path",
        "query_str": "query", "status_code": "status_code", "user_agent": "user_agent",
        "event_id": "event_id", "channel": "channel", "process_name": "process",
        "command": "command", "message": "message", "raw": "raw",
        "batch_id": "batch_id",
    }
    for column, field in mapping.items():
        value = row[column]
        if value is not None:
            doc[field] = value
    for column in ("tags", "matched_rules"):
        value = row[column]
        if value:
            doc[column] = [item for item in value.split(",") if item]
    if row["geo_lat"] is not None or row["geo_country_code"] or row["geo_country"]:
        geo: dict[str, Any] = {}
        for column, field in (
            ("geo_country", "country"),
            ("geo_country_code", "country_code"),
            ("geo_city", "city"),
            ("geo_lat", "lat"),
            ("geo_lon", "lon"),
        ):
            if row[column] is not None:
                geo[field] = row[column]
        doc["geo"] = geo
    return doc


def init_schema(conn) -> None:
    """创建日志表、告警表与索引（幂等），并补齐老库缺失的列。"""
    conn.executescript(SCHEMA_SQL)
    migrate(conn)
    conn.commit()


# ---------------------------------------------------------------------------
# 版本化迁移
#
# 用 SQLite 内置的 ``PRAGMA user_version`` 记录当前 schema 版本，每个版本对应
# 一组前向变更。原先的做法是每次启动都把全部 ``ALTER TABLE ADD COLUMN`` 跑一遍，
# 靠 ``PRAGMA table_info`` 逐列判断；随着版本增加这段代码只会越来越长，
# 也看不出「这个库是从哪一版升上来的」。
#
# 约定：每条迁移函数必须**自身幂等**（先查列再 ALTER）。原因是老库的
# ``user_version`` 可能为 0（历史版本从未写过该值），但列往往已经存在；
# 只要幂等，重跑就不会触发 ``duplicate column name``。
# ---------------------------------------------------------------------------

# 当前 schema 版本：新增迁移时递增，并把新版本追加到 MIGRATIONS 末尾
LATEST_SCHEMA_VERSION = 4


def _table_columns(conn, table: str) -> set[str]:
    """返回某张表现有的列名集合。"""
    return {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}


def _add_column(conn, table: str, column: str, ddl: str) -> bool:
    """幂等补列：列已存在时返回 False。"""
    if column in _table_columns(conn, table):
        return False
    conn.execute(ddl)
    return True


def _migrate_v2_upload_batch(conn) -> None:
    """v2：日志表补 batch_id，用于按上传批次查看与删除。"""
    if _add_column(conn, "logs", "batch_id", "ALTER TABLE logs ADD COLUMN batch_id TEXT"):
        logger.info("日志库迁移 v2：logs 表新增 batch_id 列")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_logs_batch ON logs(batch_id)")


def _migrate_v3_risk_score(conn) -> None:
    """v3：告警表补风险量化字段。

    索引必须在补列之后创建——老库的 alerts 表没有 risk_score 列，
    若在 SCHEMA_SQL 里直接建该索引会因缺列导致整个初始化失败。
    """
    added = [
        column
        for column, ddl in (
            ("risk_score", "ALTER TABLE alerts ADD COLUMN risk_score REAL DEFAULT 0"),
            ("risk_level", "ALTER TABLE alerts ADD COLUMN risk_level TEXT"),
        )
        if _add_column(conn, "alerts", column, ddl)
    ]
    if added:
        logger.info("日志库迁移 v3：alerts 表新增 %s 列", ", ".join(added))
    conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_risk ON alerts(risk_score DESC)")


def _migrate_v4_silence(conn) -> None:
    """v4：告警表补静默标记，并建索引供列表过滤。

    少了这段迁移会「静默地失效」：查询里出现未知字段会被翻译成 1=1，
    导致筛选静默告警时返回全部告警，看起来像功能没生效。
    """
    added = [
        column
        for column, ddl in (
            ("silenced", "ALTER TABLE alerts ADD COLUMN silenced INTEGER DEFAULT 0"),
            ("silence_id", "ALTER TABLE alerts ADD COLUMN silence_id TEXT"),
        )
        if _add_column(conn, "alerts", column, ddl)
    ]
    if added:
        logger.info("日志库迁移 v4：alerts 表新增 %s 列", ", ".join(added))
    conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_silenced ON alerts(silenced)")


# 版本号 -> 迁移函数（按版本升序应用）
MIGRATIONS: tuple[tuple[int, Callable[[Any], None]], ...] = (
    (2, _migrate_v2_upload_batch),
    (3, _migrate_v3_risk_score),
    (4, _migrate_v4_silence),
)


def _schema_version(conn) -> int:
    """读取当前 schema 版本（历史老库为 0）。"""
    row = conn.execute("PRAGMA user_version").fetchone()
    return int(row[0]) if row else 0


def _set_schema_version(conn, version: int) -> None:
    """写入 schema 版本（PRAGMA 不支持参数绑定，版本号来自内部常量）。"""
    conn.execute(f"PRAGMA user_version = {int(version)}")


def migrate(conn) -> list[int]:
    """按版本号逐级应用迁移，返回本次实际执行的版本号列表。

    全新库在 ``executescript(SCHEMA_SQL)`` 之后已具备全部列，各迁移函数会因
    「列已存在」而空转，最后统一把版本号补到 ``LATEST_SCHEMA_VERSION``。
    """
    current = _schema_version(conn)
    applied: list[int] = []
    for version, apply in MIGRATIONS:
        if version <= current:
            continue
        apply(conn)
        _set_schema_version(conn, version)
        applied.append(version)
    # 没有待执行的迁移时也要补齐版本记录（全新库 / 已升级完成的老库）
    if not applied and current < LATEST_SCHEMA_VERSION:
        _set_schema_version(conn, LATEST_SCHEMA_VERSION)
    return applied
