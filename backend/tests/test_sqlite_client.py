"""app/storage/sqlite_client.py：SQLite 后端的日志检索、聚合与告警存储。"""
from __future__ import annotations

import asyncio
import re
from datetime import datetime, timedelta, timezone

import pytest

from app.storage.sqlite_client import SQLiteStorage, _translate_query

UTC = timezone.utc

LOG_DOCS = [
    (
        "siem-logs-2024.10.10",
        {
            "@timestamp": "2024-10-10T01:10:00Z",
            "host": "web01",
            "source_type": "nginx",
            "level": "error",
            "src_ip": "1.1.1.1",
            "user": "root",
            "message": "failed password for root",
            "tags": ["brute", "ssh"],
            "status_code": 401,
            "geo": {"country": "CN", "country_code": "CN", "city": "Beijing"},
        },
    ),
    (
        "siem-logs-2024.10.10",
        {
            "@timestamp": "2024-10-10T01:20:00Z",
            "host": "web02",
            "source_type": "nginx",
            "level": "info",
            "src_ip": "2.2.2.2",
            "message": "GET /index.html",
            "tags": ["web"],
            "status_code": 200,
        },
    ),
    (
        "siem-logs-2024.10.10",
        {
            "@timestamp": "2024-10-10T02:05:00Z",
            "host": "web01",
            "source_type": "ssh",
            "level": "warning",
            "src_ip": "1.1.1.1",
            "message": "failed login attempt",
            "tags": ["ssh"],
            "status_code": 403,
        },
    ),
    (
        "siem-logs-2024.01.01",
        {
            "@timestamp": "2024-01-01T00:00:00Z",
            "host": "web03",
            "source_type": "nginx",
            "level": "info",
            "src_ip": "3.3.3.3",
            "message": "old entry",
        },
    ),
]


@pytest.fixture
def storage(tmp_path):
    store = SQLiteStorage(str(tmp_path / "siem.db"))
    try:
        yield store
    finally:
        asyncio.run(store.close())


@pytest.fixture
def seeded_storage(storage):
    assert asyncio.run(storage.bulk_index_logs(LOG_DOCS)) == len(LOG_DOCS)
    return storage


# ---------------------------------------------------------------- 日志检索
def test_bulk_index_and_keyword_search(seeded_storage):
    result = asyncio.run(
        seeded_storage.search(
            "siem-logs-*",
            {"simple_query_string": {"query": "failed", "fields": ["message"]}},
        )
    )

    assert result["hits"]["total"] == {"value": 2}
    # 默认按时间倒序
    assert [hit["_source"]["host"] for hit in result["hits"]["hits"]] == [
        "web01",
        "web01",
    ]
    assert result["hits"]["hits"][0]["_source"]["message"] == "failed login attempt"


def test_search_term_filter(seeded_storage):
    result = asyncio.run(
        seeded_storage.search("siem-logs-*", {"term": {"src_ip": "1.1.1.1"}})
    )

    assert result["hits"]["total"] == {"value": 2}
    assert all(hit["_source"]["src_ip"] == "1.1.1.1" for hit in result["hits"]["hits"])


def test_search_term_filter_on_tags(seeded_storage):
    result = asyncio.run(
        seeded_storage.search("siem-logs-*", {"term": {"tags": "brute"}})
    )

    assert result["hits"]["total"] == {"value": 1}
    assert result["hits"]["hits"][0]["_source"]["host"] == "web01"


def test_search_pagination(seeded_storage):
    first = asyncio.run(seeded_storage.search("siem-logs-*", page=1, size=1))
    second = asyncio.run(seeded_storage.search("siem-logs-*", page=2, size=1))
    fourth = asyncio.run(seeded_storage.search("siem-logs-*", page=4, size=1))
    beyond = asyncio.run(seeded_storage.search("siem-logs-*", page=99, size=1))

    assert first["hits"]["total"] == {"value": 4}
    assert [hit["_source"]["host"] for hit in first["hits"]["hits"]] == ["web01"]
    assert [hit["_source"]["host"] for hit in second["hits"]["hits"]] == ["web02"]
    assert [hit["_source"]["host"] for hit in fourth["hits"]["hits"]] == ["web03"]
    assert beyond["hits"]["hits"] == []


def test_search_sort_ascending(seeded_storage):
    result = asyncio.run(
        seeded_storage.search(
            "siem-logs-*", sort=[{"@timestamp": {"order": "asc"}}]
        )
    )

    hosts = [hit["_source"]["host"] for hit in result["hits"]["hits"]]
    assert hosts == ["web03", "web01", "web02", "web01"]


def test_search_terms_aggregation(seeded_storage):
    result = asyncio.run(
        seeded_storage.search(
            "siem-logs-*",
            aggs={"hosts": {"terms": {"field": "host", "size": 10}}},
        )
    )

    buckets = result["aggregations"]["hosts"]["buckets"]
    counts = {bucket["key"]: bucket["doc_count"] for bucket in buckets}
    assert counts == {"web01": 2, "web02": 1, "web03": 1}
    # terms 聚合按计数倒序
    assert buckets[0]["key"] == "web01"


def test_search_date_histogram_with_extended_bounds(seeded_storage):
    query = {
        "range": {
            "@timestamp": {
                "gte": "2024-10-10T01:15:00Z",
                "lte": "2024-10-10T03:00:00Z",
            }
        }
    }
    aggs = {
        "per_hour": {
            "date_histogram": {
                "field": "@timestamp",
                "fixed_interval": "1h",
                "extended_bounds": {
                    "min": "2024-10-10T01:00:00Z",
                    "max": "2024-10-10T03:00:00Z",
                },
            }
        }
    }

    result = asyncio.run(seeded_storage.search("siem-logs-*", query, aggs=aggs))

    assert result["hits"]["total"] == {"value": 2}
    buckets = result["aggregations"]["per_hour"]["buckets"]
    start = datetime(2024, 10, 10, 1, 0, tzinfo=UTC)
    expected_keys = [
        int((start + timedelta(hours=offset)).timestamp() * 1000) for offset in range(3)
    ]
    assert [bucket["key"] for bucket in buckets] == expected_keys
    assert [bucket["doc_count"] for bucket in buckets] == [1, 1, 0]


def test_search_nested_aggregations_and_metrics(seeded_storage):
    aggs = {
        "hosts": {
            "terms": {"field": "host"},
            "aggs": {"levels": {"terms": {"field": "level"}}},
        },
        "max_status": {"max": {"field": "status_code"}},
        "sum_status": {"sum": {"field": "status_code"}},
    }

    result = asyncio.run(seeded_storage.search("siem-logs-*", aggs=aggs))
    aggregation = result["aggregations"]

    hosts = {bucket["key"]: bucket for bucket in aggregation["hosts"]["buckets"]}
    levels = {
        bucket["key"]: bucket["doc_count"] for bucket in hosts["web01"]["levels"]["buckets"]
    }
    assert levels == {"error": 1, "warning": 1}
    assert aggregation["max_status"]["value"] == 403
    assert aggregation["sum_status"]["value"] == 1004


def test_search_missing_aggregation_buckets_are_empty(storage):
    result = asyncio.run(
        storage.search(
            "siem-logs-*", aggs={"hosts": {"terms": {"field": "host"}}}
        )
    )

    assert result["hits"]["total"] == {"value": 0}
    assert result["aggregations"]["hosts"]["buckets"] == []


# ---------------------------------------------------------------- 告警
ALERT_DOC = {
    "rule_id": "r1",
    "rule_name": "Rule One",
    "severity": "high",
    "src_ip": "1.1.1.1",
    "first_seen": "2024-10-10T01:00:00Z",
    "last_seen": "2024-10-10T01:00:00Z",
    "count": 1,
    "samples": [{"message": "first"}],
    "status": "open",
}


def test_alert_index_and_get(storage):
    alert_id = asyncio.run(storage.index_alert(ALERT_DOC))

    assert re.fullmatch(r"[0-9a-f]{32}", alert_id)
    document = asyncio.run(storage.get_doc(storage.alert_index, alert_id))
    assert document["id"] == alert_id
    assert document["rule_id"] == "r1"
    assert document["rule_name"] == "Rule One"
    assert document["count"] == 1

    listed = asyncio.run(storage.search(storage.alert_index))
    assert listed["hits"]["total"] == {"value": 1}
    assert listed["hits"]["hits"][0]["_id"] == alert_id


def test_alert_update_merges_document(storage):
    alert_id = asyncio.run(storage.index_alert(ALERT_DOC))

    updated = asyncio.run(
        storage.update_alert(
            alert_id, {"status": "acknowledged", "note": "triaged"}
        )
    )

    assert updated is True
    document = asyncio.run(storage.get_doc(storage.alert_index, alert_id))
    assert document["status"] == "acknowledged"
    assert document["note"] == "triaged"
    # 未更新字段保持不变
    assert document["rule_name"] == "Rule One"
    assert document["samples"] == [{"message": "first"}]

    assert asyncio.run(storage.update_alert("missing", {"status": "closed"})) is False


def test_field_names_map_back_to_document_shape(storage):
    """列名与文档字段名的差异必须只在存储层内部体现。

    SQLite 物理列名是 ``user_name`` / ``ts`` / ``query_str``，而对外文档结构与
    前端一律使用 ``user`` / ``@timestamp`` / ``query``。这里锁住往返一致性，
    避免以后改动 FIELD_MAP / row_to_log 时把列名泄漏到上层。
    """
    doc = {
        "@timestamp": "2026-12-15T10:00:00+00:00",
        "host": "web01",
        "user": "alice",
        "query": "/a?b=1",
        "message": "hello",
    }
    asyncio.run(storage.bulk_index_logs([("siem-logs-2026.12.15", doc)]))

    hit = asyncio.run(
        storage.search(storage.log_index_pattern, {"term": {"user": "alice"}})
    )["hits"]["hits"][0]["_source"]

    assert hit["user"] == "alice"
    assert hit["query"] == "/a?b=1"
    assert hit["@timestamp"] == "2026-12-15T10:00:00+00:00"
    # 物理列名不应出现在对外的文档结构里
    assert "user_name" not in hit
    assert "query_str" not in hit
    assert "ts" not in hit
    assert "timestamp" not in hit


def test_alert_increment_count_and_samples(storage):
    alert_id = asyncio.run(storage.index_alert(ALERT_DOC))
    last_seen = datetime(2024, 10, 10, 2, 0, tzinfo=UTC)

    for index in range(12):
        assert (
            asyncio.run(
                storage.increment_alert(alert_id, 1, last_seen, {"index": index})
            )
            is True
        )

    document = asyncio.run(storage.get_doc(storage.alert_index, alert_id))
    assert document["count"] == 13
    assert document["last_seen"] == last_seen.isoformat()
    assert document["updated_at"] == last_seen.isoformat()
    # 样本最多保留 10 条
    assert len(document["samples"]) == 10

    assert (
        asyncio.run(
            storage.increment_alert("missing", 1, last_seen, None)
        )
        is False
    )


# ---------------------------------------------------------------- 保留期清理
def test_cleanup_old_indices_removes_expired_logs(tmp_path):
    store = SQLiteStorage(str(tmp_path / "retention.db"), retention_days=30)
    try:
        old_ts = datetime.now(UTC) - timedelta(days=60)
        recent_ts = datetime.now(UTC) - timedelta(days=1)
        asyncio.run(
            store.bulk_index_logs(
                [
                    (
                        "siem-logs-old",
                        {"@timestamp": old_ts.isoformat(), "host": "old", "message": "x"},
                    ),
                    (
                        "siem-logs-new",
                        {
                            "@timestamp": recent_ts.isoformat(),
                            "host": "recent",
                            "message": "y",
                        },
                    ),
                ]
            )
        )

        removed = asyncio.run(store.cleanup_old_indices())

        assert removed == [f"siem-logs-{old_ts:%Y.%m.%d}"]
        remaining = asyncio.run(store.search("siem-logs-*"))
        assert remaining["hits"]["total"] == {"value": 1}
        assert remaining["hits"]["hits"][0]["_source"]["host"] == "recent"
    finally:
        asyncio.run(store.close())


def test_cleanup_disabled_when_retention_is_non_positive(tmp_path):
    store = SQLiteStorage(str(tmp_path / "no-retention.db"), retention_days=0)
    try:
        asyncio.run(
            store.bulk_index_logs(
                [
                    (
                        "siem-logs-old",
                        {
                            "@timestamp": "2000-01-01T00:00:00Z",
                            "host": "old",
                            "message": "x",
                        },
                    )
                ]
            )
        )

        assert asyncio.run(store.cleanup_old_indices()) == []
        assert asyncio.run(store.search("siem-logs-*"))["hits"]["total"] == {"value": 1}
    finally:
        asyncio.run(store.close())


# ---------------------------------------------------------------- 查询翻译
@pytest.mark.parametrize(
    "query, expected_sql, expected_params",
    [
        (None, "1=1", []),
        ({}, "1=1", []),
        ({"match_all": {}}, "1=1", []),
        ({"term": {"host": "web01"}}, "host = ?", ["web01"]),
        ({"term": {"_id": "abc"}}, "id = ?", ["abc"]),
        (
            {"term": {"tags": "brute"}},
            "(',' || tags || ',') LIKE ? ESCAPE '\\'",
            ["%,brute,%"],
        ),
        ({"term": {"unknown_field": "x"}}, "1=1", []),
        ({"terms": {"src_ip": ["1.1.1.1", "2.2.2.2"]}}, "src_ip IN (?,?)", ["1.1.1.1", "2.2.2.2"]),
        ({"terms": {"_id": ["a", "b"]}}, "id IN (?,?)", ["a", "b"]),
        ({"terms": {"host": []}}, "1=1", []),
        ({"exists": {"field": "src_ip"}}, "src_ip IS NOT NULL", []),
        ({"exists": {"field": "unknown_field"}}, "1=1", []),
        (
            {"range": {"status_code": {"gte": 400, "lt": 500}}},
            "status_code >= ? AND status_code < ?",
            [400, 500],
        ),
        ({"range": {"unknown_field": {"gte": 1}}}, "1=1", []),
        (
            {"simple_query_string": {"query": "failed", "fields": ["message"]}},
            "(message LIKE ? ESCAPE '\\')",
            ["%failed%"],
        ),
    ],
)
def test_translate_query_basic(query, expected_sql, expected_params):
    sql, params = _translate_query(query)
    assert sql == expected_sql
    assert params == expected_params


def test_translate_query_bool_combines_filter_must_should():
    epoch = datetime(2024, 10, 10, 5, 55, 36, tzinfo=UTC).timestamp()
    query = {
        "bool": {
            "filter": [{"term": {"host": "web01"}}],
            "must": [
                {"range": {"@timestamp": {"gte": "2024-10-10T05:55:36Z"}}},
            ],
            "should": [
                {"term": {"level": "error"}},
                {"term": {"level": "warning"}},
            ],
        }
    }

    sql, params = _translate_query(query)

    assert sql == "(host = ?) AND (ts_epoch >= ?) AND ((level = ?) OR (level = ?))"
    assert params == ["web01", epoch, "error", "warning"]


def test_translate_query_bool_should_only():
    sql, params = _translate_query(
        {"bool": {"should": [{"term": {"level": "error"}}]}}
    )

    assert sql == "((level = ?))"
    assert params == ["error"]


def test_translate_query_range_on_time_fields():
    sql, params = _translate_query(
        {
            "range": {
                "@timestamp": {
                    "gte": "2024-10-10T05:55:36Z",
                    "lt": "2024-10-11T00:00:00Z",
                }
            }
        }
    )

    assert sql == "ts_epoch >= ? AND ts_epoch < ?"
    assert params == [
        datetime(2024, 10, 10, 5, 55, 36, tzinfo=UTC).timestamp(),
        datetime(2024, 10, 11, tzinfo=UTC).timestamp(),
    ]

    sql, params = _translate_query(
        {"range": {"first_seen": {"gte": "2024-10-10T00:00:00Z"}}}
    )
    assert sql == "first_seen_epoch >= ?"
    assert params == [datetime(2024, 10, 10, tzinfo=UTC).timestamp()]


def test_translate_query_fulltext_escapes_like_wildcards():
    query = {
        "simple_query_string": {
            "query": "failed 50%",
            "fields": ["message", "raw^2"],
        }
    }

    sql, params = _translate_query(query)

    term = "(message LIKE ? ESCAPE '\\' OR raw LIKE ? ESCAPE '\\')"
    assert sql == f"{term} AND {term}"
    # 每个 token 都要在每列上做包含匹配；% 需要转义，否则会被当通配符
    assert params == ["%failed%", "%failed%", "%50\\%%", "%50\\%%"]


def test_translate_query_multi_match_uses_resolved_columns():
    sql, params = _translate_query(
        {"multi_match": {"query": "a b", "fields": ["host", "user"]}}
    )

    term = "(host LIKE ? ESCAPE '\\' OR user_name LIKE ? ESCAPE '\\')"
    assert sql == f"{term} AND {term}"
    assert params == ["%a%", "%a%", "%b%", "%b%"]
