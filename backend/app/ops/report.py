"""报表生成：阶段性安全报表，用于总结汇报与合规证明。

报表基于已有的告警、风险、资产、工单、漏洞数据做汇总，不重复存储：
每次请求实时计算，保证数字与各页面一致（不会出现「报表说 100 条、告警页 92 条」）。
"""
from __future__ import annotations

import asyncio
import csv
import io
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable

logger = logging.getLogger(__name__)

# 支持的报表周期
PERIODS: dict[str, tuple[str, int]] = {
    "daily": ("日报", 1),
    "weekly": ("周报", 7),
    "monthly": ("月报", 30),
}


def period_range(period: str) -> tuple[str, datetime, datetime]:
    """返回 (周期名, 开始时间, 结束时间)。"""
    label, days = PERIODS.get(period, PERIODS["daily"])
    end = datetime.now(timezone.utc)
    return label, end - timedelta(days=days), end


async def build_report(
    period: str,
    search: Callable[..., Awaitable[dict[str, Any]]],
    alert_index: str,
    log_pattern: str,
    risk_params: Any = None,
    ops: Any = None,
    hostnames: list[str] | None = None,
) -> dict[str, Any]:
    """生成一份报表：覆盖指标、TOP 排行、风险与处置情况。

    hostnames 为 None 表示全量（管理员）；给列表时只统计这些主机（空列表 = 无数据）。
    """
    from app.engine import risk as risk_model

    label, start, end = period_range(period)
    window = {"range": {"first_seen": {"gte": start.isoformat(), "lte": end.isoformat()}}}
    log_window = {"range": {"@timestamp": {"gte": start.isoformat(), "lte": end.isoformat()}}}
    if hostnames is not None:
        host_scope = {
            "terms": {"host": list(hostnames) if hostnames else ["__no_visible_host__"]}
        }
        window = {"bool": {"filter": [window, host_scope]}}
        log_window = {"bool": {"filter": [log_window, host_scope]}}

    alerts_resp, logs_resp = await asyncio.gather(
        search(
            index=alert_index,
            query=window,
            size=0,
            aggs={
                "by_severity": {"terms": {"field": "severity", "size": 10}},
                "by_status": {"terms": {"field": "status", "size": 10}},
                "by_rule": {"terms": {"field": "rule_name", "size": 10}},
                "by_host": {"terms": {"field": "host", "size": 10}},
                "by_src": {"terms": {"field": "src_ip", "size": 10}},
                "by_level": {"terms": {"field": "risk_level", "size": 10}},
                "total_risk": {"sum": {"field": "risk_score"}},
                "total_count": {"sum": {"field": "count"}},
            },
        ),
        search(
            index=log_pattern,
            query=log_window,
            size=0,
            aggs={"by_source": {"terms": {"field": "source_type", "size": 10}}},
        ),
    )

    agg = alerts_resp.get("aggregations", {})

    def buckets(name: str, limit: int = 10) -> list[dict[str, Any]]:
        return [
            {"key": item["key"], "count": item["doc_count"]}
            for item in agg.get(name, {}).get("buckets", [])[:limit]
        ]

    total_risk = float(agg.get("total_risk", {}).get("value") or 0)
    safety = risk_model.safety_score(risk_params, total_risk) if risk_params else None

    # 处置闭环：已关闭 / 未处理 的比例
    status_counts = {item["key"]: item["doc_count"] for item in agg.get("by_status", {}).get("buckets", [])}
    total_alerts = alerts_resp["hits"]["total"]["value"]
    closed = status_counts.get("closed", 0)

    report: dict[str, Any] = {
        "period": period,
        "period_label": label,
        "start": start.isoformat(),
        "end": end.isoformat(),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "logs_total": logs_resp["hits"]["total"]["value"],
            "alerts_total": total_alerts,
            "alert_events": int(agg.get("total_count", {}).get("value") or 0),
            "closed_alerts": closed,
            "close_rate": round(closed / total_alerts * 100, 1) if total_alerts else 0.0,
            "total_risk": round(total_risk, 2),
            "safety_score": safety,
        },
        "severity": {item["key"]: item["count"] for item in buckets("by_severity")},
        "risk_levels": {item["key"]: item["count"] for item in buckets("by_level")},
        "status": status_counts,
        "top_rules": buckets("by_rule"),
        "top_hosts": buckets("by_host"),
        "top_sources": buckets("by_src"),
        "log_sources": [
            {"key": item["key"], "count": item["doc_count"]}
            for item in logs_resp.get("aggregations", {}).get("by_source", {}).get("buckets", [])
        ],
    }

    # 工单与漏洞属于可选的运营数据，未启用时不影响报表生成
    if ops is not None:
        try:
            report["tickets"] = ops_tickets_summary(hostnames)
        except Exception as exc:  # noqa: BLE001 - 报表缺一块不应整体失败
            logger.debug("报表汇总工单失败：%s", exc)
        try:
            if hostnames is None:
                report["vulnerabilities"] = await asyncio.to_thread(ops.vuln_stats)
            else:
                report["vulnerabilities"] = await asyncio.to_thread(ops.vuln_stats, hostnames)
        except Exception as exc:  # noqa: BLE001
            logger.debug("报表汇总漏洞失败：%s", exc)
    return report


def _ticket_summary(tickets: list[dict[str, Any]]) -> dict[str, Any]:
    """在已过滤的工单列表上汇总（供受限账号使用）。"""
    statuses = ("open", "in_progress", "resolved", "closed")
    by_status = {status: 0 for status in statuses}
    by_assignee: dict[str, int] = {}
    overdue = 0
    now = _now_iso()
    for ticket in tickets:
        status = str(ticket.get("status") or "")
        by_status[status] = by_status.get(status, 0) + 1
        if status != "closed":
            assignee = str(ticket.get("assignee") or "未指派")
            by_assignee[assignee] = by_assignee.get(assignee, 0) + 1
            deadline = ticket.get("sla_deadline")
            if deadline and str(deadline) < now:
                overdue += 1
    return {
        "total": len(tickets),
        "by_status": by_status,
        "overdue": overdue,
        "by_assignee": by_assignee,
    }


def ops_tickets_summary(hostnames: list[str] | None = None) -> dict[str, Any]:
    """工单汇总；给 hostnames 时只统计这些主机的工单。"""
    from app.state import state

    if state.tickets is None:
        return {}
    if hostnames is None:
        return state.tickets.stats()
    _total, items = state.tickets.list(page=1, size=200, hostnames=hostnames)
    return _ticket_summary(items)


def _now_iso() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()


def to_csv(report: dict[str, Any]) -> str:
    """把报表导出为 CSV（Excel 可直接打开）。"""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["Mini SIEM 安全报表"])
    writer.writerow(["报表周期", report.get("period_label")])
    writer.writerow(["统计区间", f"{report.get('start')} ~ {report.get('end')}"])
    writer.writerow(["生成时间", report.get("generated_at")])
    writer.writerow([])

    writer.writerow(["概览指标", "数值"])
    for key, label in (
        ("logs_total", "日志总量"),
        ("alerts_total", "告警总数"),
        ("alert_events", "告警事件数"),
        ("closed_alerts", "已关闭告警"),
        ("close_rate", "关闭率(%)"),
        ("total_risk", "风险总量"),
        ("safety_score", "安全评分"),
    ):
        writer.writerow([label, report.get("summary", {}).get(key, "")])
    writer.writerow([])

    for section, title, key_name in (
        ("top_rules", "TOP 触发规则", "key"),
        ("top_hosts", "TOP 受影响主机", "key"),
        ("top_sources", "TOP 攻击源", "key"),
    ):
        writer.writerow([title, "次数"])
        for item in report.get(section, []):
            writer.writerow([item[key_name], item["count"]])
        writer.writerow([])

    writer.writerow(["告警等级分布", "数量"])
    for key, value in report.get("severity", {}).items():
        writer.writerow([key, value])
    return buffer.getvalue()