"""针对本轮优化所修缺陷的回归测试。

覆盖：
1. ``ThresholdCounter`` 混用 aware/naive 时间戳不再抛 TypeError。
2. ``_translate_query`` 支持 bool 子句写成单个对象、支持 must_not、range 边界类型
   非法时不崩、时间格式非法时抛出可转 400 的 ValueError。
3. ``increment_alert`` 保留**最近** 10 条样本而不是最早 10 条。
4. ``format_description`` 用事件字段与正则命名分组渲染占位符，未知占位符降级成
   ``-`` 而不是把整段模板原样吐出。
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from app.engine.aggregator import ThresholdCounter
from app.engine.matcher import RuleHit, format_description
from app.storage.sqlite_client import SQLiteStorage, _translate_query

UTC = timezone.utc
ALERT_INDEX = "siem-alerts"


def _alert_doc(**overrides):
    """构造一条最小可入库的告警文档。"""
    doc = {
        "rule_id": "rule-1",
        "rule_name": "rule-1",
        "severity": "high",
        "status": "open",
        "first_seen": "2024-10-10T02:00:00+00:00",
        "last_seen": "2024-10-10T02:00:00+00:00",
        "count": 1,
        "description": "desc",
        "samples": [],
    }
    doc.update(overrides)
    return doc


# ------------------------------------------------------------ 阈值计数器时区
def test_threshold_counter_mixes_naive_and_aware_timestamps():
    """同一分组先收 aware、再收 naive 时间戳，不应抛 naive/aware 比较错误。"""
    counter = ThresholdCounter()
    aware = datetime(2024, 10, 10, 1, 0, tzinfo=UTC)
    naive = datetime(2024, 10, 10, 1, 0, 30)

    assert counter.add("rule", "k", aware, 60) == 1
    assert counter.add("rule", "k", naive, 60) == 2
    # naive 被补成 UTC 后与 aware 落在同一窗口
    assert counter.add("rule", "k", aware + timedelta(seconds=10), 60) == 3


# ------------------------------------------------------------ 查询翻译加固
def test_translate_bool_accepts_single_object_clause():
    sql, params = _translate_query({"bool": {"filter": {"term": {"host": "web01"}}}})

    assert sql == "(host = ?)"
    assert params == ["web01"]


def test_translate_bool_must_not_is_negated():
    query = {"bool": {"must": [{"term": {"host": "web01"}}], "must_not": [{"term": {"level": "info"}}]}}

    sql, params = _translate_query(query)

    assert "NOT (level = ?)" in sql
    assert params == ["web01", "info"]


def test_translate_bool_must_not_skips_untranslatable_clause():
    """无法翻译的子句（返回 1=1）不能参与取反，否则会排除全部数据。"""
    sql, _ = _translate_query({"bool": {"must_not": [{"term": {"unknown_field": "x"}}]}})

    assert sql == "1=1"


def test_translate_range_with_non_dict_bounds_is_ignored():
    sql, params = _translate_query({"range": {"@timestamp": "2024-10-10"}})

    assert sql == "1=1"
    assert params == []


def test_translate_range_with_invalid_time_raises_value_error():
    """非法时间边界要抛 ValueError（接口转 400），而不是 500。/"""
    with pytest.raises(ValueError) as excinfo:
        _translate_query({"range": {"@timestamp": {"gte": "not-a-time"}}})

    assert "时间格式无效" in str(excinfo.value)


# ------------------------------------------------------------ 告警样本保留
def test_increment_alert_keeps_latest_samples(tmp_path):
    storage = SQLiteStorage(str(tmp_path / "alerts.db"))

    async def scenario():
        try:
            alert_id = await storage.index_alert(_alert_doc(), "a1")
            for index in range(12):
                await storage.increment_alert(
                    alert_id,
                    1,
                    datetime(2024, 10, 10, 2, index, tzinfo=UTC),
                    {"raw": f"sample-{index}"},
                )
            return await storage.get_doc(ALERT_INDEX, alert_id)
        finally:
            await storage.close()

    doc = asyncio.run(scenario())
    samples = doc["samples"]

    assert len(samples) == 10
    # 保留最近 12 条中的后 10 条
    assert [item["raw"] for item in samples] == [f"sample-{i}" for i in range(2, 12)]
    assert doc["count"] == 13


# ------------------------------------------------------------ 描述渲染
def _hit(event, rule, extracted=None, groups=None):
    return RuleHit(
        rule=rule,
        event=event,
        groups=groups or {},
        extracted=extracted or {},
        group_key="src_ip=1.2.3.4",
    )


def test_format_description_uses_event_fields(event_factory, rule_factory):
    """事件字段（如 user_agent）要能渲染，不能退化成原始模板。"""
    event = event_factory(src_ip="1.2.3.4", user_agent="sqlmap/1.7.2", host="web01")
    rule = rule_factory(description="源 IP {src_ip} 访问 {host}，UA: {user_agent}")

    assert format_description(rule, _hit(event, rule)) == "源 IP 1.2.3.4 访问 web01，UA: sqlmap/1.7.2"


def test_format_description_prefers_regex_extracted_over_event_field(event_factory, rule_factory):
    """正则抓到的值优先于事件字段：syslog 里 event.src_ip 常为空。"""
    event = event_factory(src_ip=None, user=None)
    rule = rule_factory(description="账号 {user} 从 {src_ip} 登录")

    rendered = format_description(rule, _hit(event, rule, extracted={"user": "deploy", "src_ip": "10.0.0.5"}))

    assert rendered == "账号 deploy 从 10.0.0.5 登录"


def test_format_description_unknown_placeholder_falls_back_to_dash(event_factory, rule_factory):
    event = event_factory()
    rule = rule_factory(description="主机 {host} 触发 {no_such_field}")

    assert format_description(rule, _hit(event, rule)) == "主机 web01 触发 -"
