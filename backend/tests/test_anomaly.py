"""app/engine/anomaly.py：登录行为基线建立与异常评分。"""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.engine import anomaly

UTC = timezone.utc


def _event(user="alice", hour=9, src_ip="1.2.3.4", rule="SSH 登录成功"):
    """构造一条登录类告警（时间是 UTC）。"""
    return {
        "user": user,
        "rule_name": rule,
        "src_ip": src_ip,
        "first_seen": datetime(2024, 10, 10, hour, 0, tzinfo=UTC).isoformat(),
    }


def test_build_baseline_needs_enough_samples():
    """样本不足时明确返回无法建立基线，而不是硬凑结论。"""
    result = anomaly.build_baseline([_event() for _ in range(5)])
    assert result["available"] is False
    assert "样本不足" in result["reason"]


def test_build_baseline_learns_active_hours():
    """基线会记录每个账号活跃的小时分布。"""
    events = [_event(hour=9) for _ in range(12)] + [_event(hour=14) for _ in range(12)]
    baseline = anomaly.build_baseline(events)
    assert baseline["available"] is True
    assert baseline["hours_by_user"]["alice"] == [9, 14]
    assert baseline["samples"] == 24


def test_build_baseline_computes_hourly_stats():
    events = [_event(hour=9) for _ in range(20)]
    baseline = anomaly.build_baseline(events)
    assert baseline["hourly_mean"] == 20.0
    # 只有一个小时间桶，标准差为 0
    assert baseline["hourly_std"] == 0.0


def test_score_event_flags_new_hour():
    """账号出现在历史从未出现过的小时即判为异常。"""
    # 铺满 6 个以上小时，才允许做时段判定
    events = []
    for hour in (8, 9, 10, 11, 13, 14, 15, 16):
        events.extend([_event(hour=hour) for _ in range(4)])
    baseline = anomaly.build_baseline(events)
    assert len(baseline["hours_by_user"]["alice"]) >= anomaly.MIN_HOURS_OBSERVED

    # 凌晨 3 点登录：历史没有
    reasons = anomaly.score_event(baseline, _event(hour=3))
    assert len(reasons) == 1
    assert "03 时" in reasons[0]


def test_score_event_normal_hour_is_clean():
    events = []
    for hour in (8, 9, 10, 11, 13, 14, 15, 16):
        events.extend([_event(hour=hour) for _ in range(4)])
    baseline = anomaly.build_baseline(events)
    assert anomaly.score_event(baseline, _event(hour=9)) == []


def test_score_event_skips_hour_check_when_few_hours():
    """账号活跃小时太少时不做时段判定，避免把新账号全判成异常。"""
    events = [_event(hour=9) for _ in range(20)]
    baseline = anomaly.build_baseline(events)
    # 只有 1 个活跃小时 < MIN_HOURS_OBSERVED，不应判异常
    assert anomaly.score_event(baseline, _event(hour=3)) == []


def test_score_event_new_source():
    """平时来源很少的账号换新来源会被标记。"""
    events = []
    for hour in (8, 9, 10, 11, 13, 14):
        events.extend([_event(hour=hour, src_ip="1.2.3.4") for _ in range(4)])
    baseline = anomaly.build_baseline(events)
    reasons = anomaly.score_event(baseline, _event(hour=9, src_ip="9.9.9.9"), known_source=False)
    assert any("新的来源 IP" in reason for reason in reasons)


def test_score_event_known_source_not_flagged():
    events = []
    for hour in (8, 9, 10, 11, 13, 14):
        events.extend([_event(hour=hour) for _ in range(4)])
    baseline = anomaly.build_baseline(events)
    assert anomaly.score_event(baseline, _event(hour=9), known_source=True) == []


def test_score_event_unavailable_baseline():
    """基线不可用时不做任何判定。"""
    baseline = anomaly.build_baseline([])
    assert anomaly.score_event(baseline, _event(hour=3)) == []


def test_detect_burst():
    """超过 3σ 的登录量判为异常爆发。"""
    baseline = {"available": True, "hourly_mean": 10.0, "hourly_std": 2.0}
    assert anomaly.detect_burst(baseline, 10) is None
    assert anomaly.detect_burst(baseline, 17) is not None  # (17-10)/2 = 3.5σ
    # 标准差为 0 时不做判定
    assert anomaly.detect_burst({"available": True, "hourly_mean": 5, "hourly_std": 0}, 100) is None


def test_summarize_baseline_unavailable():
    summary = anomaly.summarize_baseline({"available": False, "reason": "没数据", "samples": 3})
    assert summary["available"] is False
    assert summary["reason"] == "没数据"


def test_summarize_baseline_users():
    events = []
    for hour in (8, 9, 10):
        events.extend([_event(user="alice", hour=hour) for _ in range(5)])
        events.extend([_event(user="bob", hour=hour) for _ in range(3)])
    summary = anomaly.summarize_baseline(anomaly.build_baseline(events))
    assert summary["available"] is True
    # 活跃小时多的用户在前面
    assert summary["users"][0]["user"] == "alice"
    assert summary["users"][0]["active_hours"] == 3


def test_parse_hour_handles_invalid():
    assert anomaly._parse_hour(None) is None
    assert anomaly._parse_hour("not-a-time") is None
    assert anomaly._parse_hour("2024-10-10T09:00:00Z") == 9


def test_parse_hour_naive_treated_as_utc():
    """无时区的时间按 UTC 解释，与后端存储一致。"""
    assert anomaly._parse_hour("2024-10-10T09:00:00") == 9