"""关联分析与溯源接口：攻击链、攻击路径、影响范围与失陷资产。"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.utils import parse_page, parse_time, require_api_token
from app.api.scope import host_filter
from app.engine import correlation
from app.state import state

router = APIRouter(tags=["关联与溯源"], dependencies=[Depends(require_api_token)])

# 一次最多扫描的告警条数（关联是内存计算，过大容易拖慢接口）
MAX_SCAN = correlation.MAX_SCAN_ALERTS


async def _load_alerts(
    hours: int, status: str | None = None, operator: str = "__api_token__"
) -> list[dict[str, Any]]:
    """拉取时间窗内的告警，用于内存关联分析（按账号可见范围过滤）。"""
    if state.storage is None:
        raise HTTPException(status_code=503, detail="存储后端尚未就绪")
    start = parse_time(f"{hours}h")
    filters: list[dict[str, Any]] = [{"range": {"first_seen": {"gte": start.isoformat()}}}]
    if status:
        filters.append({"term": {"status": status}})
    scope = host_filter(operator)
    if scope:
        filters.append(scope)
    resp = await state.storage.search(
        index=state.storage.alert_index,
        query={"bool": {"filter": filters}},
        sort=[{"first_seen": {"order": "asc"}}],
        page=1,
        size=MAX_SCAN,
    )
    return [{"id": hit["_id"], **hit["_source"]} for hit in resp["hits"]["hits"]]


@router.get("/correlation/chains", summary="攻击链列表")
async def list_chains(
    hours: int = Query(default=24, ge=1, le=720),
    window_minutes: int = Query(
        default=correlation.DEFAULT_CORRELATION_WINDOW_MINUTES,
        ge=5,
        le=1440,
        description="同一攻击链内相邻告警的最大间隔（分钟）",
    ),
    status: str | None = Query(default=None, description="只看某状态的告警，如 open"),
    operator: str = Depends(require_api_token),
) -> dict[str, Any]:
    """把同一源 IP 的多条规则命中按时间窗串成攻击链。"""
    alerts = await _load_alerts(hours, status, operator)
    chains = correlation.build_chains(alerts, window_minutes=window_minutes)

    # 列表视图不返回逐条告警明细，避免响应过大
    items = []
    for chain in chains:
        item = {key: value for key, value in chain.items() if key != "alerts"}
        item["impact"] = correlation.impact_of(chain)
        item["compromised"] = correlation.detect_compromised(chain)
        items.append(item)
    return {
        "hours": hours,
        "window_minutes": window_minutes,
        "scanned": len(alerts),
        "total": len(items),
        "items": items,
    }


@router.get("/correlation/chains/{src_ip}", summary="单个源 IP 的攻击链与攻击路径")
async def chain_detail(
    src_ip: str,
    hours: int = Query(default=72, ge=1, le=720),
    window_minutes: int = Query(default=correlation.DEFAULT_CORRELATION_WINDOW_MINUTES, ge=5, le=1440),
    operator: str = Depends(require_api_token),
) -> dict[str, Any]:
    """返回该攻击源的完整攻击链、逐步攻击路径与失陷资产判定。"""
    alerts = await _load_alerts(hours, None, operator)
    # include_single=True：详情页需要看到只有一条规则的攻击源，否则用户点了却拿到空态
    chains = correlation.build_chains(alerts, window_minutes=window_minutes, include_single=True)
    paths = [correlation.trace_path(chain) for chain in chains]
    return {
        "src_ip": src_ip,
        "hours": hours,
        "chain_count": len(chains),
        "chains": [
            {**{k: v for k, v in chain.items() if k != "alerts"}, "steps": path["steps"]}
            for chain, path in zip(chains, paths)
        ],
        "path": paths[0] if paths else None,
        "compromised": correlation.detect_compromised(chains[0]) if chains else [],
        "impact": correlation.impact_of(chains[0]) if chains else None,
    }


@router.get("/trace/impact/{src_ip}", summary="影响范围分析")
async def impact_analysis(
    src_ip: str,
    hours: int = Query(default=72, ge=1, le=720),
    operator: str = Depends(require_api_token),
) -> dict[str, Any]:
    """判断某个攻击源影响到了哪些资产。"""
    alerts = [
        alert
        for alert in await _load_alerts(hours, None, operator)
        if alert.get("src_ip") == src_ip
    ]
    if not alerts:
        raise HTTPException(status_code=404, detail=f"最近 {hours} 小时没有来自 {src_ip} 的告警")
    # 影响范围要看全部命中，不能因为「只有一条规则」就丢掉
    chains = correlation.build_chains(alerts, include_single=True)
    merged = _merge_chains(src_ip, chains)
    return {"src_ip": src_ip, **correlation.impact_of(merged)}


def _merge_chains(src_ip: str, chains: list[dict[str, Any]]) -> dict[str, Any]:
    """把一个源的多个攻击链合并成一份用于影响范围分析的整体视图。"""
    if len(chains) == 1:
        return chains[0]
    merged = {
        "src_ip": src_ip,
        "hosts": sorted({host for chain in chains for host in chain["hosts"]}),
        "rules": sorted({rule for chain in chains for rule in chain["rules"]}),
        "stages": sorted({stage for chain in chains for stage in chain["stages"]}),
        "stage_labels": [],
        "alerts": [item for chain in chains for item in chain["alerts"]],
        "total_risk": round(sum(chain["total_risk"] for chain in chains), 2),
        "advanced": any(chain["advanced"] for chain in chains),
        "depth": max((chain["depth"] for chain in chains), default=0),
    }
    merged["stage_labels"] = correlation.stage_labels(merged["stages"])
    return merged


@router.get("/trace/compromised", summary="疑似失陷资产")
async def compromised_assets(
    hours: int = Query(default=72, ge=1, le=720),
    operator: str = Depends(require_api_token),
) -> dict[str, Any]:
    """汇总窗口内所有疑似失陷的内网资产（按风险分排序）。"""
    alerts = await _load_alerts(hours, None, operator)
    # 失陷判定必须覆盖全部告警：只命中一条「命令执行」也足以说明问题
    chains = correlation.build_chains(alerts, include_single=True)

    suspects: dict[str, dict[str, Any]] = {}
    for chain in chains:
        for item in correlation.detect_compromised(chain):
            entry = suspects.setdefault(
                item["host"],
                {
                    "host": item["host"],
                    "reasons": [],
                    "risk": 0.0,
                    "sources": [],
                    "first_time": item["first_time"],
                },
            )
            for reason in item["reasons"]:
                if reason not in entry["reasons"]:
                    entry["reasons"].append(reason)
            entry["risk"] = round(entry["risk"] + item["risk"], 2)
            if chain["src_ip"] not in entry["sources"]:
                entry["sources"].append(chain["src_ip"])

    items = sorted(suspects.values(), key=lambda item: item["risk"], reverse=True)
    return {
        "hours": hours,
        "scanned": len(alerts),
        "total": len(items),
        "items": items,
        # 提示口径：这只是信号，需要人工确认是否真的失陷
        "note": "该列表基于告警阶段自动推断，仅作排查线索，需人工确认",
    }


@router.get("/trace/timeline", summary="攻击时间线")
async def attack_timeline(
    hours: int = Query(default=24, ge=1, le=720),
    limit: int = Query(default=50, ge=1, le=200),
    operator: str = Depends(require_api_token),
) -> dict[str, Any]:
    """按时间顺序返回最新的攻击事件，用于溯源自上而下的时间线视图。"""
    alerts = await _load_alerts(hours, None, operator)
    views = [correlation._alert_view(alert) for alert in alerts]
    views = [view for view in views if view["moment"]]
    views.sort(key=lambda item: item["moment"], reverse=True)

    items = []
    for view in views[: parse_page(limit, 200)]:
        items.append(
            {
                "id": view["id"],
                "time": view["moment"].isoformat(),
                "stage": view["stage"],
                "stage_label": view["stage_label"],
                "rule_name": view["rule_name"],
                "severity": view["severity"],
                "risk_score": view["risk_score"],
                "host": view["host"],
                "src_ip": view["src_ip"],
                "count": view["count"],
            }
        )
    return {
        "hours": hours,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "items": items,
    }