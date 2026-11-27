"""app/ops/report.py：报表周期、汇总与 CSV 导出。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from app.ops.report import PERIODS, build_report, period_range, to_csv


def test_period_range():
    """周期范围：日报 1 天、周报 7 天、月报 30 天。"""
    label, start, end = period_range("weekly")
    assert label == "周报"
    assert (end - start).days == 7
    # 未知周期退化为日报
    assert period_range("nope")[0] == "日报"
    assert set(PERIODS) == {"daily", "weekly", "monthly"}


def _fake_search(captured):
    """构造一个假的 search 函数，按调用顺序返回告警 / 日志的聚合结果。"""

    async def search(index=None, query=None, size=None, aggs=None, **kwargs):
        captured.append(index)
        if "alerts" in str(index):
            return {
                "hits": {"total": {"value": 10}, "hits": []},
                "aggregations": {
                    "by_severity": {"buckets": [{"key": "critical", "doc_count": 3}]},
                    "by_status": {"buckets": [{"key": "closed", "doc_count": 6}]},
                    "by_rule": {"buckets": [{"key": "SQL 注入", "doc_count": 5}]},
                    "by_host": {"buckets": [{"key": "web-01", "doc_count": 5}]},
                    "by_src": {"buckets": [{"key": "1.2.3.4", "doc_count": 5}]},
                    "by_level": {"buckets": [{"key": "medium", "doc_count": 4}]},
                    "total_risk": {"value": 25.5},
                    "total_count": {"value": 8},
                },
            }
        return {
            "hits": {"total": {"value": 1000}, "hits": []},
            "aggregations": {"by_source": {"buckets": [{"key": "nginx", "doc_count": 900}]}},
        }

    return search


def test_build_report_summary():
    """报表汇总覆盖指标、分布与 TOP 排行。"""
    captured: list = []
    report = asyncio.run(
        build_report("weekly", _fake_search(captured), "siem-alerts", "siem-logs-*", ops=None)
    )
    assert report["period"] == "weekly"
    assert report["summary"]["logs_total"] == 1000
    assert report["summary"]["alerts_total"] == 10
    assert report["summary"]["alert_events"] == 8
    assert report["summary"]["closed_alerts"] == 6
    assert report["summary"]["close_rate"] == 60.0
    assert report["severity"] == {"critical": 3}
    assert report["top_rules"][0]["key"] == "SQL 注入"
    assert report["log_sources"][0]["key"] == "nginx"
    # 未传 risk_params 时不计算安全评分
    assert report["summary"]["safety_score"] is None


def test_build_report_with_risk_params():
    """传入风险参数时计算安全评分。"""
    from app.engine.risk import RiskParams

    class _S:
        risk_half_life_hours = 24.0
        risk_severity_weights = {}
        risk_importance_weights = {}

    report = asyncio.run(
        build_report(
            "daily",
            _fake_search([]),
            "siem-alerts",
            "siem-logs-*",
            risk_params=RiskParams.from_settings(_S()),
            ops=None,
        )
    )
    assert 0 <= report["summary"]["safety_score"] <= 100


def test_report_zero_alerts_close_rate():
    """没有告警时关闭率为 0，不出现除零。"""

    async def empty_search(index=None, **kwargs):
        return {"hits": {"total": {"value": 0}, "hits": []}, "aggregations": {}}

    report = asyncio.run(build_report("daily", empty_search, "siem-alerts", "siem-logs-*"))
    assert report["summary"]["close_rate"] == 0.0
    assert report["summary"]["alerts_total"] == 0


def test_to_csv_contains_sections():
    """CSV 导出包含概览、TOP 与等级分布。"""
    captured: list = []
    report = asyncio.run(
        build_report("daily", _fake_search(captured), "siem-alerts", "siem-logs-*")
    )
    content = to_csv(report)
    assert "Mini SIEM 安全报表" in content
    assert "日志总量" in content
    assert "TOP 触发规则" in content
    assert "SQL 注入" in content
    assert "生成时间" in content


def test_report_has_generated_at():
    captured: list = []
    report = asyncio.run(
        build_report("daily", _fake_search(captured), "siem-alerts", "siem-logs-*")
    )
    assert report["generated_at"]
    assert datetime.fromisoformat(report["generated_at"]).tzinfo is not None