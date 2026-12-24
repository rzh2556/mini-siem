"""统计接口：总览指标、时间趋势、攻击地图数据。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, Query

from app.api.utils import parse_time, require_api_token
from app.api.scope import host_filter
from app.config import settings
from app.engine import forecast as forecast_engine
from app.engine import risk as risk_model
from app.engine.risk import RiskParams
from app.models.constants import SEVERITY_ORDER
from app.state import state
from app.utils.time import UNIT_SECONDS

router = APIRouter(prefix="/stats", tags=["统计"], dependencies=[Depends(require_api_token)])

ALLOWED_INTERVALS = {"10m", "30m", "1h", "3h", "6h", "12h", "1d"}


@router.get("/overview", summary="总览指标")
async def overview(
    hours: int = Query(default=24, ge=1, le=720),
    operator: str = Depends(require_api_token),
) -> dict[str, Any]:
    """返回仪表盘顶部指标卡与 TOP 排行榜数据。"""
    start = parse_time(f"{hours}h")
    log_query: dict[str, Any] = {"range": {"@timestamp": {"gte": start.isoformat()}}}
    alert_window: dict[str, Any] = {"range": {"first_seen": {"gte": start.isoformat()}}}
    scope = host_filter(operator)
    if scope:
        # 非管理员只看自己负责主机的统计
        log_query = {"bool": {"filter": [scope, log_query]}}
        alert_window = {"bool": {"filter": [scope, alert_window]}}
    storage = state.storage

    (
        log_total,
        alerts_resp,
        open_alerts,
        top_src_ips,
        top_countries,
        source_types,
        hosts,
    ) = await asyncio.gather(
        storage.count(storage.log_index_pattern, log_query),
        storage.search(
            index=storage.alert_index,
            query=alert_window,
            size=0,
            aggs={
                "by_severity": {"terms": {"field": "severity", "size": 10}},
                "by_rule": {"terms": {"field": "rule_name", "size": 10}},
                "by_status": {"terms": {"field": "status", "size": 10}},
            },
        ),
        # 与 alerts_total 使用同一时间窗口，避免同一页面两个指标口径不一致
        storage.count(
            storage.alert_index,
            {"bool": {"filter": [{"term": {"status": "open"}}, alert_window]}},
        ),
        storage.search(
            index=storage.alert_index,
            query=alert_window,
            size=0,
            aggs={
                "top": {
                    "terms": {"field": "src_ip", "size": 10},
                    "aggs": {
                        "country": {"terms": {"field": "geo.country_code", "size": 1}},
                        "severity": {"terms": {"field": "severity", "size": 1}},
                    },
                }
            },
        ),
        storage.search(
            index=storage.alert_index,
            query=alert_window,
            size=0,
            aggs={"top": {"terms": {"field": "geo.country_code", "size": 10}}},
        ),
        storage.search(
            index=storage.log_index_pattern,
            query=log_query,
            size=0,
            aggs={"top": {"terms": {"field": "source_type", "size": 10}}},
        ),
        storage.search(
            index=storage.log_index_pattern,
            query=log_query,
            size=0,
            aggs={"top": {"terms": {"field": "host", "size": 10}}},
        ),
    )

    agg = alerts_resp.get("aggregations", {})
    severity_buckets = {
        b["key"]: b["doc_count"] for b in agg.get("by_severity", {}).get("buckets", [])
    }

    top_ips = []
    for bucket in top_src_ips.get("aggregations", {}).get("top", {}).get("buckets", []):
        country_buckets = bucket.get("country", {}).get("buckets", [])
        severity_buckets_ = bucket.get("severity", {}).get("buckets", [])
        top_ips.append(
            {
                "src_ip": bucket["key"],
                "count": bucket["doc_count"],
                "country_code": country_buckets[0]["key"] if country_buckets else None,
                "severity": severity_buckets_[0]["key"] if severity_buckets_ else None,
            }
        )

    return {
        "hours": hours,
        "logs_total": log_total,
        "alerts_total": alerts_resp["hits"]["total"]["value"],
        "open_alerts": open_alerts,
        "severity_distribution": {
            level: severity_buckets.get(level, 0) for level in ("critical", "high", "medium", "low")
        },
        "top_rules": [
            {"name": b["key"], "count": b["doc_count"]}
            for b in agg.get("by_rule", {}).get("buckets", [])
        ],
        "status_distribution": {
            b["key"]: b["doc_count"] for b in agg.get("by_status", {}).get("buckets", [])
        },
        "top_src_ips": top_ips,
        "top_countries": [
            {"country_code": b["key"], "count": b["doc_count"]}
            for b in top_countries.get("aggregations", {}).get("top", {}).get("buckets", [])
        ],
        "source_types": [
            {"name": b["key"], "count": b["doc_count"]}
            for b in source_types.get("aggregations", {}).get("top", {}).get("buckets", [])
        ],
        "hosts": [
            {"name": b["key"], "count": b["doc_count"]}
            for b in hosts.get("aggregations", {}).get("top", {}).get("buckets", [])
        ],
    }


@router.get("/timeline", summary="日志与告警时间趋势")
async def timeline(
    hours: int = Query(default=24, ge=1, le=720),
    interval: str = Query(default="1h"),
    operator: str = Depends(require_api_token),
) -> dict[str, Any]:
    """返回按时间分桶的日志量与告警量，用于折线图展示。"""
    if interval not in ALLOWED_INTERVALS:
        interval = "1h"
    start = parse_time(f"{hours}h")
    end = datetime.now(timezone.utc)
    bounds = {"min": start.isoformat(), "max": end.isoformat()}
    storage = state.storage
    scope = host_filter(operator)

    def _scope(q: dict[str, Any]) -> dict[str, Any]:
        return {"bool": {"filter": [scope, q]}} if scope else q

    logs_resp, alerts_resp = await asyncio.gather(
        storage.search(
            index=storage.log_index_pattern,
            query=_scope({"range": {"@timestamp": {"gte": start.isoformat()}}}),
            size=0,
            aggs={
                "series": {
                    "date_histogram": {
                        "field": "@timestamp",
                        "fixed_interval": interval,
                        "min_doc_count": 0,
                        "extended_bounds": bounds,
                    }
                }
            },
        ),
        storage.search(
            index=storage.alert_index,
            query=_scope({"range": {"first_seen": {"gte": start.isoformat()}}}),
            size=0,
            aggs={
                "series": {
                    "date_histogram": {
                        "field": "first_seen",
                        "fixed_interval": interval,
                        "min_doc_count": 0,
                        "extended_bounds": bounds,
                    },
                    "aggs": {"hits": {"sum": {"field": "count"}}},
                }
            },
        ),
    )

    alert_map = {
        b["key"]: int(b.get("hits", {}).get("value", 0))
        for b in alerts_resp.get("aggregations", {}).get("series", {}).get("buckets", [])
    }
    points = []
    for bucket in logs_resp.get("aggregations", {}).get("series", {}).get("buckets", []):
        ts = datetime.fromtimestamp(bucket["key"] / 1000, tz=timezone.utc)
        points.append(
            {
                "time": ts.isoformat(),
                "logs": bucket["doc_count"],
                "alerts": alert_map.get(bucket["key"], 0),
            }
        )
    return {"interval": interval, "points": points}


@router.get("/geo", summary="攻击地图数据")
async def geo_map(
    hours: int = Query(default=72, ge=1, le=720),
    limit: int = Query(default=500, ge=1, le=2000),
    operator: str = Depends(require_api_token),
) -> dict[str, Any]:
    """返回带地理坐标的攻击源汇总，用于世界地图打点与攻击链路展示。"""
    start = parse_time(f"{hours}h")
    storage = state.storage
    filters: list[dict[str, Any]] = [
        {"range": {"last_seen": {"gte": start.isoformat()}}},
        {"exists": {"field": "geo.lat"}},
    ]
    scope = host_filter(operator)
    if scope:
        filters.append(scope)
    resp = await storage.search(
        index=storage.alert_index,
        query={"bool": {"filter": filters}},
        sort=[{"last_seen": {"order": "desc"}}],
        page=1,
        size=limit,
    )

    points: dict[str, dict[str, Any]] = {}
    for hit in resp["hits"]["hits"]:
        src = hit["_source"]
        ip = src.get("src_ip") or hit["_id"]
        geo = src.get("geo") or {}
        entry = points.setdefault(
            ip,
            {
                "src_ip": ip,
                "country": geo.get("country"),
                "country_code": geo.get("country_code"),
                "city": geo.get("city"),
                "lat": geo.get("lat"),
                "lon": geo.get("lon"),
                "count": 0,
                "severity": src.get("severity", "low"),
                "rules": [],
                "last_seen": src.get("last_seen"),
                "hosts": [],
            },
        )
        entry["count"] += int(src.get("count", 1))
        if SEVERITY_ORDER.get(src.get("severity", "low"), 0) > SEVERITY_ORDER.get(entry["severity"], 0):
            entry["severity"] = src.get("severity")
        if src.get("rule_name") and src["rule_name"] not in entry["rules"]:
            entry["rules"].append(src["rule_name"])
        if src.get("host") and src["host"] not in entry["hosts"]:
            entry["hosts"].append(src["host"])
        if src.get("last_seen") and src["last_seen"] > (entry["last_seen"] or ""):
            entry["last_seen"] = src["last_seen"]

    attackers = sorted(points.values(), key=lambda x: x["count"], reverse=True)
    return {
        "total": sum(p["count"] for p in attackers),
        "attackers": attackers,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/attackers", summary="攻击源排行榜")
async def attackers(
    hours: int = Query(default=24, ge=1, le=720),
    limit: int = Query(default=20, ge=1, le=100),
    operator: str = Depends(require_api_token),
) -> dict[str, Any]:
    """按告警次数排名攻击源 IP，并附带被攻击主机与命中规则。"""
    start = parse_time(f"{hours}h")
    storage = state.storage
    scope = host_filter(operator)
    base: dict[str, Any] = {"range": {"last_seen": {"gte": start.isoformat()}}}
    if scope:
        base = {"bool": {"filter": [scope, base]}}
    resp = await storage.search(
        index=storage.alert_index,
        query=base,
        size=0,
        aggs={
            "top": {
                "terms": {"field": "src_ip", "size": limit},
                "aggs": {
                    "hosts": {"terms": {"field": "host", "size": 5}},
                    "rules": {"terms": {"field": "rule_name", "size": 5}},
                    "country": {"terms": {"field": "geo.country_code", "size": 1}},
                    "severity": {"terms": {"field": "severity", "size": 1}},
                    "last": {"max": {"field": "last_seen"}},
                },
            }
        },
    )
    result = []
    for bucket in resp.get("aggregations", {}).get("top", {}).get("buckets", []):
        result.append(
            {
                "src_ip": bucket["key"],
                "count": bucket["doc_count"],
                "hosts": [b["key"] for b in bucket.get("hosts", {}).get("buckets", [])],
                "rules": [b["key"] for b in bucket.get("rules", {}).get("buckets", [])],
                "country_code": (bucket.get("country", {}).get("buckets") or [{}])[0].get("key"),
                "severity": (bucket.get("severity", {}).get("buckets") or [{}])[0].get("key"),
                "last_seen": bucket.get("last", {}).get("value_as_string"),
            }
        )
    return {"hours": hours, "items": result}


@router.get("/risk", summary="风险量化统计")
async def risk_overview(
    hours: int = Query(default=24, ge=1, le=720),
    top: int = Query(default=10, ge=1, le=50),
    operator: str = Depends(require_api_token),
) -> dict[str, Any]:
    """返回安全评分、风险等级分布、风险最高的告警与被攻击资产排行。

    安全评分把窗口内的风险总量按饱和曲线映射到 0~100（越高越安全），
    归一化基线取「critical 等级 + 最高重要性资产 + 刚发生 + 高频」的理论分。
    """
    params = state.aggregator.risk_params if state.aggregator else RiskParams.from_settings(settings)
    storage = state.storage
    start = parse_time(f"{hours}h")
    filters: list[dict[str, Any]] = [
        {"range": {"first_seen": {"gte": start.isoformat()}}},
        {"terms": {"status": ["open", "acknowledged"]}},
    ]
    scope = host_filter(operator)
    if scope:
        filters.append(scope)
    # 只统计未关闭的告警：已处置的风险不应继续拉低安全评分
    active = {"bool": {"filter": filters}}

    alerts_resp, by_level_resp, by_asset_resp = await asyncio.gather(
        storage.search(
            index=storage.alert_index,
            query=active,
            sort=[{"risk_score": {"order": "desc"}}],
            page=1,
            size=top,
        ),
        storage.search(
            index=storage.alert_index,
            query=active,
            size=0,
            aggs={
                "by_level": {"terms": {"field": "risk_level", "size": 10}},
                # 精确总和必须用聚合算：只取前 N 条明细求和会低估总量、把安全评分抬高
                "total": {"sum": {"field": "risk_score"}},
            },
        ),
        storage.search(
            index=storage.alert_index,
            query=active,
            size=0,
            aggs={
                "by_asset": {
                    "terms": {"field": "host", "size": top},
                    "aggs": {
                        "risk": {"sum": {"field": "risk_score"}},
                        "severity": {"terms": {"field": "severity", "size": 1}},
                        "last": {"max": {"field": "last_seen"}},
                    },
                }
            },
        ),
    )

    hits = alerts_resp["hits"]["hits"]
    # 总风险用聚合结果（精确），安全评分据此换算；等级分布同样来自聚合
    level_agg = by_level_resp.get("aggregations", {})
    total_risk = round(float(level_agg.get("total", {}).get("value") or 0.0), 2)

    top_alerts = [
        {
            "id": hit["_id"],
            "rule_name": hit["_source"].get("rule_name"),
            "severity": hit["_source"].get("severity"),
            "risk_score": hit["_source"].get("risk_score", 0.0),
            "risk_level": hit["_source"].get("risk_level"),
            "host": hit["_source"].get("host"),
            "src_ip": hit["_source"].get("src_ip"),
            "count": hit["_source"].get("count", 1),
            "last_seen": hit["_source"].get("last_seen"),
        }
        for hit in hits[:top]
    ]

    top_assets = []
    for bucket in by_asset_resp.get("aggregations", {}).get("by_asset", {}).get("buckets", []):
        top_assets.append(
            {
                "host": bucket["key"],
                "risk": round(float(bucket.get("risk", {}).get("value") or 0.0), 2),
                "alerts": bucket["doc_count"],
                "severity": (bucket.get("severity", {}).get("buckets") or [{}])[0].get("key"),
                "last_seen": bucket.get("last", {}).get("value_as_string"),
            }
        )

    level_buckets = {
        b["key"]: b["doc_count"]
        for b in level_agg.get("by_level", {}).get("buckets", [])
    }
    return {
        "hours": hours,
        "safety_score": risk_model.safety_score(params, total_risk),
        "total_risk": total_risk,
        "active_alerts": alerts_resp["hits"]["total"]["value"],
        "risk_levels": {
            level: level_buckets.get(level, 0)
            for level in ("critical", "high", "medium", "low")
        },
        "top_alerts": top_alerts,
        "top_assets": top_assets,
        "params": {
            "half_life_hours": params.half_life_hours,
            "severity_weights": params.severity_weights,
            "importance_weights": params.importance_weights,
        },
    }


@router.get("/forecast", summary="态势趋势预测")
async def forecast(
    hours: int = Query(default=72, ge=1, le=720),
    interval: str = Query(default="1h"),
    steps: int = Query(default=6, ge=1, le=24, description="预测未来多少个时间点"),
    operator: str = Depends(require_api_token),
) -> dict[str, Any]:
    """基于历史日志与告警序列预测未来趋势。

    用线性回归外推 + 残差标准差构造置信带，纯统计方法，不依赖机器学习库。
    预测结果只反映「按当前趋势延续会怎样」，不含突发因素，用于容量与值班安排参考。
    """
    if interval not in ALLOWED_INTERVALS:
        interval = "1h"
    storage = state.storage
    start = parse_time(f"{hours}h")
    end = datetime.now(timezone.utc)
    bounds = {"min": start.isoformat(), "max": end.isoformat()}
    scope = host_filter(operator)

    def _scope(q: dict[str, Any]) -> dict[str, Any]:
        return {"bool": {"filter": [scope, q]}} if scope else q

    logs_resp, alerts_resp = await asyncio.gather(
        storage.search(
            index=storage.log_index_pattern,
            query=_scope({"range": {"@timestamp": {"gte": start.isoformat()}}}),
            size=0,
            aggs={
                "series": {
                    "date_histogram": {
                        "field": "@timestamp",
                        "fixed_interval": interval,
                        "min_doc_count": 0,
                        "extended_bounds": bounds,
                    }
                }
            },
        ),
        storage.search(
            index=storage.alert_index,
            query=_scope({"range": {"first_seen": {"gte": start.isoformat()}}}),
            size=0,
            aggs={
                "series": {
                    "date_histogram": {
                        "field": "first_seen",
                        "fixed_interval": interval,
                        "min_doc_count": 0,
                        "extended_bounds": bounds,
                    }
                }
            },
        ),
    )

    alert_map = {
        bucket["key"]: bucket["doc_count"]
        for bucket in alerts_resp.get("aggregations", {}).get("series", {}).get("buckets", [])
    }
    points = [
        {
            "time": datetime.fromtimestamp(bucket["key"] / 1000, tz=timezone.utc).isoformat(),
            "logs": bucket["doc_count"],
            "alerts": alert_map.get(bucket["key"], 0),
        }
        for bucket in logs_resp.get("aggregations", {}).get("series", {}).get("buckets", [])
    ]

    # 分桶间隔换算成分钟，用于生成未来时间轴
    seconds = UNIT_SECONDS.get(interval[-1], 3600) * int(interval[:-1] or 1)
    result = forecast_engine.build_forecast(points, steps=steps, interval_minutes=seconds // 60)

    # 环比：当前窗口 vs 前一个同长度窗口
    half = max(1, len(points) // 2)
    current_alerts = sum(point["alerts"] for point in points[half:])
    previous_alerts = sum(point["alerts"] for point in points[:half])
    return {
        "hours": hours,
        "interval": interval,
        "points": points,
        **result,
        "comparison": forecast_engine.compare_windows(current_alerts, previous_alerts),
    }


@router.get("/anomaly", summary="异常行为基线")
async def anomaly(
    hours: int = Query(default=168, ge=24, le=8760),
    operator: str = Depends(require_api_token),
) -> dict[str, Any]:
    """用统计基线发现「不符合平时习惯」的登录行为。

    与规则引擎互补：规则抓已知攻击特征，基线抓「这台主机/账号平时不是这样」的偏离。
    样本不足时明确返回无法建立基线，而不是给出一个不可信的结论。
    """
    from app.engine import anomaly as anomaly_engine

    storage = state.storage
    start = parse_time(f"{hours}h")
    filters: list[dict[str, Any]] = [
        {"range": {"first_seen": {"gte": start.isoformat()}}},
        {"terms": {"severity": ["low", "medium", "high", "critical"]}},
    ]
    scope = host_filter(operator)
    if scope:
        filters.append(scope)
    resp = await storage.search(
        index=storage.alert_index,
        query={"bool": {"filter": filters}},
        sort=[{"first_seen": {"order": "asc"}}],
        page=1,
        size=1000,
    )
    events = [{"id": hit["_id"], **hit["_source"]} for hit in resp["hits"]["hits"]]

    # 只取登录类告警做基线：攻击流量（如 SQL 注入）的时段分布没有稳定规律
    login_events = [
        event
        for event in events
        if any(word in str(event.get("rule_name") or "") for word in ("登录", "暴破", "锁定", "logon"))
    ]

    baseline = anomaly_engine.build_baseline(login_events)
    return {
        "hours": hours,
        "scanned": len(events),
        "login_events": len(login_events),
        "baseline": anomaly_engine.summarize_baseline(baseline),
        "note": "基线检测结果仅作排查线索，需结合业务判断；样本不足时不会给出结论",
    }
