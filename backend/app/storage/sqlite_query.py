"""SQLite 查询翻译器：把 Elasticsearch DSL 子集翻译成 SQL。"""

import json
import logging
from datetime import datetime, timezone
from typing import Any, Callable

from app.utils.time import to_epoch, parse_interval_to_seconds
from .sqlite_schema import FIELD_MAP, TIME_FIELDS, row_to_log

logger = logging.getLogger(__name__)

RANGE_OPS = {"gte": ">=", "gt": ">", "lte": "<=", "lt": "<"}

# WHERE 恒真子句：无法翻译的查询一律退化为「不过滤」，而不是丢弃全部数据
TRUE_CLAUSE = "1=1"

Clause = tuple[str, list[Any]]


def _escape_like(text: str) -> str:
    """转义 LIKE 通配符。"""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _resolve_column(field: str) -> str | None:
    """把 ES 字段名解析成 SQLite 列名。"""
    return FIELD_MAP.get(field)


def _fulltext_clause(text: str, fields: list[str]) -> tuple[str, list[Any]]:
    """全文检索 → LIKE 子句：不同词 AND，同一词多字段 OR。"""
    columns: list[str] = []
    for field in fields or []:
        column = _resolve_column(field.split("^")[0].strip())
        if column and column not in columns:
            columns.append(column)
    tokens = [token for token in (text or "").split() if token]
    if not columns or not tokens:
        return TRUE_CLAUSE, []
    clauses: list[str] = []
    params: list[Any] = []
    for token in tokens:
        conditions = " OR ".join(f"{column} LIKE ? ESCAPE '\\'" for column in columns)
        clauses.append(f"({conditions})")
        params.extend([f"%{_escape_like(token)}%"] * len(columns))
    return " AND ".join(clauses), params


def _normalize_clause_list(value: Any) -> list[Any]:
    """ES bool 子句：单对象 → [对象]，列表 → 去空。"""
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [item for item in value if item]
    return []


def _first_entry(payload: Any) -> tuple[str, Any] | None:
    """取 ``{字段: 值}`` 形式的唯一键值对；结构非法或为空时返回 None。"""
    if not isinstance(payload, dict) or not payload:
        return None
    field, value = next(iter(payload.items()))
    return str(field), value


# ---------------------------------------------------------------------------
# 各类查询的翻译函数：每个函数只负责一种 DSL 查询类型
# ---------------------------------------------------------------------------


def _translate_match_all(_payload: Any) -> Clause:
    """match_all：无条件。"""
    return TRUE_CLAUSE, []


def _translate_bool(payload: Any) -> Clause:
    """bool 查询：filter/must 取交集、must_not 取反、should 取并集。"""
    bool_query = payload or {}
    if not isinstance(bool_query, dict):
        return TRUE_CLAUSE, []

    clauses: list[str] = []
    params: list[Any] = []

    for section in ("filter", "must"):
        for sub in _normalize_clause_list(bool_query.get(section)):
            sql, sub_params = translate_query(sub)
            clauses.append(f"({sql})")
            params.extend(sub_params)

    # must_not 是排除语义：无法翻译的条件不参与取反，否则会排除掉全部数据
    for sub in _normalize_clause_list(bool_query.get("must_not")):
        sql, sub_params = translate_query(sub)
        if sql == TRUE_CLAUSE and not sub_params:
            continue
        clauses.append(f"NOT ({sql})")
        params.extend(sub_params)

    should = _normalize_clause_list(bool_query.get("should"))
    if should:
        options: list[str] = []
        option_params: list[Any] = []
        for sub in should:
            sql, sub_params = translate_query(sub)
            options.append(f"({sql})")
            option_params.extend(sub_params)
        clauses.append("(" + " OR ".join(options) + ")")
        params.extend(option_params)

    return (" AND ".join(clauses) if clauses else TRUE_CLAUSE), params


def _translate_term(payload: Any) -> Clause:
    """term：精确等值，兼容 _id、数组类字段与布尔值。"""
    entry = _first_entry(payload)
    if entry is None:
        return TRUE_CLAUSE, []
    field, value = entry
    if field == "_id":
        return "id = ?", [value]
    column = _resolve_column(field)
    if column is None:
        return TRUE_CLAUSE, []
    # 数组类字段（tags / matched_rules）以逗号分隔存储，需要用包含匹配
    if column in ("tags", "matched_rules"):
        return (
            f"(',' || {column} || ',') LIKE ? ESCAPE '\\'",
            [f"%,{_escape_like(str(value))},%"],
        )
    # 布尔字段在 SQLite 中以 0/1 整数存储，直接绑 True/False 会查不到任何行
    if isinstance(value, bool):
        return f"{column} = ?", [1 if value else 0]
    return f"{column} = ?", [value]


def _translate_terms(payload: Any) -> Clause:
    """terms：字段值集合包含匹配（IN）。"""
    entry = _first_entry(payload)
    if entry is None:
        return TRUE_CLAUSE, []
    field, raw_values = entry
    column = "id" if field == "_id" else _resolve_column(field)
    values = list(raw_values or [])
    if column is None or not values:
        return TRUE_CLAUSE, []
    placeholders = ",".join("?" * len(values))
    return f"{column} IN ({placeholders})", values


def _translate_range(payload: Any) -> Clause:
    """range：数值/时间区间比较。"""
    entry = _first_entry(payload)
    if entry is None:
        return TRUE_CLAUSE, []
    field, bounds = entry
    if not isinstance(bounds, dict):
        # 写法非法（例如 {"range": {"timestamp": "2025-10-12"}}）时不要 500
        return TRUE_CLAUSE, []
    if field in TIME_FIELDS:
        column = TIME_FIELDS[field][1]
        is_time = True
    else:
        column = _resolve_column(field) or ""
        is_time = False
    if not column:
        return TRUE_CLAUSE, []

    parts: list[str] = []
    params: list[Any] = []
    for op, value in bounds.items():
        if op not in RANGE_OPS:
            continue
        parts.append(f"{column} {RANGE_OPS[op]} ?")
        params.append(to_epoch(value) if is_time else value)
    return (" AND ".join(parts) if parts else TRUE_CLAUSE), params


def _translate_exists(payload: Any) -> Clause:
    """exists：字段非空。"""
    field = payload.get("field", "") if isinstance(payload, dict) else ""
    column = _resolve_column(field)
    return (f"{column} IS NOT NULL" if column else TRUE_CLAUSE), []


def _translate_fulltext(payload: Any) -> Clause:
    """simple_query_string / multi_match 共用：按字段列表做子串匹配。"""
    if not isinstance(payload, dict):
        return TRUE_CLAUSE, []
    return _fulltext_clause(payload.get("query", ""), payload.get("fields", []))


# 查询类型 → 翻译函数。顺序即优先级：结构特征最强的 match_all / bool 先判。
_QUERY_TRANSLATORS: tuple[tuple[str, Callable[[Any], Clause]], ...] = (
    ("match_all", _translate_match_all),
    ("bool", _translate_bool),
    ("term", _translate_term),
    ("terms", _translate_terms),
    ("range", _translate_range),
    ("exists", _translate_exists),
    ("simple_query_string", _translate_fulltext),
    ("multi_match", _translate_fulltext),
)


def translate_query(query: dict[str, Any] | None) -> Clause:
    """把 ES 查询 DSL 子集翻译成 SQL WHERE 子句与参数列表。

    按 ``_QUERY_TRANSLATORS`` 的声明顺序取首个命中的查询类型，交给对应函数翻译：
    新增一种 DSL 查询只需往表里加一行，无需改动本函数（避免长 if/elif 链）。
    """
    if not query:
        return TRUE_CLAUSE, []
    for kind, translator in _QUERY_TRANSLATORS:
        if kind in query:
            return translator(query[kind])
    return TRUE_CLAUSE, []


def build_order_clause(table: str, sort: list[Any] | None) -> str:
    """排序参数 → ORDER BY 子句，默认按时间倒序。"""
    default_column = "last_seen_epoch" if table == "alerts" else "ts_epoch"
    if not sort:
        return f" ORDER BY {default_column} DESC"
    parts: list[str] = []
    for item in sort:
        field, options = next(iter(item.items()))
        column = (
            TIME_FIELDS[field][1] if field in TIME_FIELDS else _resolve_column(field)
        )
        if not column:
            continue
        direction = "ASC" if str(options.get("order", "desc")).lower() == "asc" else "DESC"
        parts.append(f"{column} {direction}")
    return f" ORDER BY {', '.join(parts)}" if parts else f" ORDER BY {default_column} DESC"


def row_to_hit(table: str, row) -> dict[str, Any]:
    """数据库行 → {_id, _source} 检索结果。"""
    if table == "alerts":
        return {"_id": row["id"], "_source": json.loads(row["data"])}
    return {"_id": str(row["id"]), "_source": row_to_log(row)}


class QueryTranslator:
    """DSL→SQL 翻译器：无状态，只依赖连接执行查询与聚合。"""

    def __init__(self, conn, prefix: str) -> None:
        self._conn = conn
        self._prefix = prefix

    @property
    def alert_index(self) -> str:
        return f"{self._prefix}-alerts"

    @property
    def log_index_pattern(self) -> str:
        return f"{self._prefix}-logs-*"

    def table_name(self, index: str) -> str:
        """索引名 → 表名。"""
        return "alerts" if index == self.alert_index else "logs"

    def search_sync(
        self,
        index: str,
        query: dict[str, Any] | None,
        sort: list[Any] | None,
        page: int,
        size: int,
        aggs: dict[str, Any] | None,
    ) -> dict[str, Any]:
        """同步检索：先总数 + 聚合，再分页取文档。"""
        table = self.table_name(index)
        where, params = translate_query(query)
        total = int(
            self._conn.execute(f"SELECT COUNT(*) FROM {table} WHERE {where}", params).fetchone()[0]
        )

        hits: list[dict[str, Any]] = []
        if size > 0:
            order = build_order_clause(table, sort)
            offset = max(0, (page - 1) * size)
            rows = self._conn.execute(
                f"SELECT * FROM {table} WHERE {where}{order} LIMIT ? OFFSET ?",
                [*params, size, offset],
            ).fetchall()
            hits = [row_to_hit(table, row) for row in rows]

        aggregations: dict[str, Any] = {}
        for name, spec in (aggs or {}).items():
            aggregations[name] = self._aggregate(table, where, params, spec)

        return {
            "hits": {"total": {"value": total}, "hits": hits},
            "aggregations": aggregations,
        }

    def count_sync(self, index: str, query: dict[str, Any] | None) -> int:
        table = self.table_name(index)
        where, params = translate_query(query)
        row = self._conn.execute(f"SELECT COUNT(*) FROM {table} WHERE {where}", params).fetchone()
        return int(row[0])

    def get_doc_sync(self, index: str, doc_id: str) -> dict[str, Any] | None:
        table = self.table_name(index)
        row = self._conn.execute(f"SELECT * FROM {table} WHERE id = ?", (doc_id,)).fetchone()
        if not row:
            return None
        payload = json.loads(row["data"]) if table == "alerts" else row_to_log(row)
        return {"id": row["id"], **payload}

    def _aggregate(
        self,
        table: str,
        where: str,
        params: list[Any],
        spec: dict[str, Any],
        extra_where: str = "",
        extra_params: tuple[Any, ...] = (),
    ) -> dict[str, Any]:
        """执行单个聚合（terms / date_histogram / sum / max）。"""
        condition = f"({where}){extra_where}"
        bound = [*params, *extra_params]

        if "terms" in spec:
            return self._terms_agg(table, condition, bound, spec)
        if "date_histogram" in spec:
            return self._histogram_agg(table, condition, bound, spec)
        if "sum" in spec:
            column = _resolve_column(spec["sum"].get("field", "")) or "count"
            value = self._conn.execute(
                f"SELECT SUM({column}) FROM {table} WHERE {condition}", bound
            ).fetchone()[0]
            return {"value": value or 0}
        if "max" in spec:
            field = spec["max"].get("field", "")
            if field in TIME_FIELDS:
                column = TIME_FIELDS[field][1]
                value = self._conn.execute(
                    f"SELECT MAX({column}) FROM {table} WHERE {condition}", bound
                ).fetchone()[0]
                if value is None:
                    return {"value": None}
                stamp = datetime.fromtimestamp(int(value), tz=timezone.utc).isoformat()
                return {"value": value * 1000, "value_as_string": stamp}
            column = _resolve_column(field) or field
            value = self._conn.execute(
                f"SELECT MAX({column}) FROM {table} WHERE {condition}", bound
            ).fetchone()[0]
            return {"value": value}
        return {}

    def _terms_agg(
        self, table: str, condition: str, params: list[Any], spec: dict[str, Any]
    ) -> dict[str, Any]:
        cfg = spec["terms"]
        column = _resolve_column(cfg.get("field", ""))
        if not column:
            return {"buckets": []}
        limit = int(cfg.get("size", 10))
        rows = self._conn.execute(
            f"SELECT {column} AS k, COUNT(*) AS c FROM {table} "
            f"WHERE {condition} AND {column} IS NOT NULL "
            f"GROUP BY {column} ORDER BY c DESC LIMIT ?",
            [*params, limit],
        ).fetchall()
        sub_aggs = spec.get("aggs") or {}
        buckets = []
        for row in rows:
            bucket: dict[str, Any] = {"key": row["k"], "doc_count": int(row["c"])}
            for name, sub in sub_aggs.items():
                bucket[name] = self._aggregate(
                    table, condition, params, sub, f" AND {column} = ?", (row["k"],)
                )
            buckets.append(bucket)
        return {"buckets": buckets}

    def _histogram_agg(
        self, table: str, condition: str, params: list[Any], spec: dict[str, Any]
    ) -> dict[str, Any]:
        cfg = spec["date_histogram"]
        field = cfg.get("field", "@timestamp")
        if field not in TIME_FIELDS:
            return {"buckets": []}
        column = TIME_FIELDS[field][1]
        step = parse_interval_to_seconds(cfg.get("fixed_interval", "1h"))
        rows = self._conn.execute(
            f"SELECT ({column} / ?) * ? AS b, COUNT(*) AS c FROM {table} "
            f"WHERE {condition} GROUP BY b ORDER BY b",
            [step, step, *params],
        ).fetchall()
        counts = {int(row["b"]): int(row["c"]) for row in rows}

        bounds = cfg.get("extended_bounds") or {}
        if bounds.get("min") is not None and bounds.get("max") is not None:
            start = int(to_epoch(bounds["min"]) // step * step)
            end = int(to_epoch(bounds["max"]) // step * step)
        elif counts:
            start, end = min(counts), max(counts)
        else:
            start = end = 0

        sub_aggs = spec.get("aggs") or {}
        buckets = []
        current = start
        while current <= end:
            bucket: dict[str, Any] = {"key": current * 1000, "doc_count": counts.get(current, 0)}
            for name, sub in sub_aggs.items():
                bucket[name] = self._aggregate(
                    table, condition, params, sub,
                    f" AND {column} >= ? AND {column} < ?", (current, current + step),
                )
            buckets.append(bucket)
            current += step
        return {"buckets": buckets}
