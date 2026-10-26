"""app/engine/aggregator.py：告警抑制、冷却时间与阈值滑窗计数。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.engine.aggregator import AlertAggregator, ThresholdCounter
from app.models.schemas import Rule, SuppressionConfig, ThresholdConfig

T0 = datetime(2024, 10, 10, 1, 0, tzinfo=timezone.utc)


@pytest.fixture
def aggregator():
    return AlertAggregator(
        cooldown=300,
        whitelist={"9.9.9.9"},
        ignore_internal=False,
        min_severity="medium",
    )


# ---------------------------------------------------------------- 抑制规则
def test_severity_below_min_is_suppressed(aggregator):
    rule = Rule(id="low", name="low", severity="low")
    assert aggregator.should_suppress(rule, "8.8.8.8") is True


def test_severity_equal_min_is_not_suppressed(aggregator):
    rule = Rule(id="medium", name="medium", severity="medium")
    assert aggregator.should_suppress(rule, "8.8.8.8") is False


def test_whitelisted_ip_is_suppressed(aggregator):
    rule = Rule(id="high", name="high", severity="high")
    assert aggregator.should_suppress(rule, "9.9.9.9") is True


def test_rule_level_ignore_ips(aggregator):
    rule = Rule(
        id="ignore",
        name="ignore",
        severity="high",
        suppression=SuppressionConfig(ignore_ips=["7.7.7.7"]),
    )
    assert aggregator.should_suppress(rule, "7.7.7.7") is True
    assert aggregator.should_suppress(rule, "8.8.8.8") is False


def test_rule_level_ignore_internal(aggregator):
    rule = Rule(
        id="internal",
        name="internal",
        severity="high",
        suppression=SuppressionConfig(ignore_internal=True),
    )
    assert aggregator.should_suppress(rule, "10.1.2.3") is True
    # 公网地址不受 ignore_internal 影响
    assert aggregator.should_suppress(rule, "8.8.8.8") is False


def test_global_ignore_internal():
    aggregator = AlertAggregator(
        cooldown=60, whitelist=set(), ignore_internal=True, min_severity="low"
    )
    rule = Rule(id="high", name="high", severity="high")

    assert aggregator.should_suppress(rule, "192.168.1.10") is True
    assert aggregator.should_suppress(rule, "10.0.0.5") is True
    assert aggregator.should_suppress(rule, "8.8.8.8") is False


def test_empty_src_ip_is_not_suppressed(aggregator):
    rule = Rule(id="high", name="high", severity="high")
    assert aggregator.should_suppress(rule, None) is False


# ---------------------------------------------------------------- 冷却 / 分组
def test_cooldown_for_uses_rule_override(aggregator):
    default_rule = Rule(id="default", name="default", severity="high")
    override_rule = Rule(
        id="override",
        name="override",
        severity="high",
        suppression=SuppressionConfig(cooldown=60),
    )

    assert aggregator.cooldown_for(default_rule) == 300
    assert aggregator.cooldown_for(override_rule) == 60


def test_build_group_key_default_and_missing_values():
    rule = Rule(id="r", name="r", severity="high")

    assert AlertAggregator.build_group_key(rule, {}) == "src_ip=-"
    assert AlertAggregator.build_group_key(rule, {"src_ip": "1.1.1.1"}) == "src_ip=1.1.1.1"


def test_build_group_key_multiple_fields():
    rule = Rule(
        id="r",
        name="r",
        severity="high",
        threshold=ThresholdConfig(group_by=["src_ip", "user"]),
    )

    key = AlertAggregator.build_group_key(rule, {"src_ip": "1.1.1.1"})
    assert key == "src_ip=1.1.1.1|user=-"


# ---------------------------------------------------------------- 阈值计数器
def test_threshold_counter_sliding_window():
    counter = ThresholdCounter()

    counts = [
        counter.add("rule", "key", T0 + timedelta(seconds=offset), 10)
        for offset in range(5)
    ]
    assert counts == [1, 2, 3, 4, 5]

    # 窗口左边界是包含的：t0 在 t0+10 的 10 秒窗口内
    assert counter.add("rule", "key", T0 + timedelta(seconds=10), 10) == 6
    # t0+15 时窗口为 [t0+5, t0+15]，t0..t0+4 全部过期，只剩 t0+10 与新事件
    assert counter.add("rule", "key", T0 + timedelta(seconds=15), 10) == 2


def test_threshold_counter_is_isolated_per_rule_and_group():
    counter = ThresholdCounter()

    assert counter.add("rule-a", "g1", T0, 60) == 1
    assert counter.add("rule-a", "g2", T0, 60) == 1
    assert counter.add("rule-b", "g1", T0, 60) == 1
    assert counter.add("rule-a", "g1", T0 + timedelta(seconds=1), 60) == 2


def test_threshold_counter_reset():
    counter = ThresholdCounter()
    counter.add("rule", "key", T0, 60)
    assert counter.add("rule", "key", T0 + timedelta(seconds=1), 60) == 2

    counter.reset("rule", "key")
    assert counter.add("rule", "key", T0 + timedelta(seconds=2), 60) == 1


def test_threshold_counter_prune_drops_empty_buckets():
    counter = ThresholdCounter()
    counter.add("rule", "key", T0, 10)

    assert counter.prune(T0 + timedelta(seconds=100)) is None
    # 过期数据已被清空，重新计数从 1 开始
    assert counter.add("rule", "key", T0 + timedelta(seconds=101), 10) == 1


def test_threshold_counter_accepts_naive_timestamps():
    """naive 时间戳（无时区）不应抛 TypeError：入口统一补成 UTC。"""
    counter = ThresholdCounter()
    counter.add("rule", "key", datetime(2024, 10, 10, 1, 0), 60)
    assert counter.add("rule", "key", datetime(2024, 10, 10, 1, 0, 30), 60) == 2
