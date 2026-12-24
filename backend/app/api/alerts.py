"""告警管理接口：查询、详情、状态流转、批量处理，以及单条告警的 AI 研判。"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.utils import (
    parse_page,
    parse_time,
    require_admin,
    require_api_token,
    require_operator,
    time_range_filter,
)
from app.api.scope import can_access_host as _can_access, host_filter, require_host_access
from app.engine import ai
from app.engine.firewall import FirewallError, FirewallManager, format_ban_row
from app.models.schemas import AlertBanRequest, AlertUpdate, BulkAlertUpdate, SearchResult
from app.state import state

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/alerts", tags=["告警"], dependencies=[Depends(require_api_token)])

# 重复点击「AI 分析」时，多久以内的结果直接复用（秒）
ANALYSIS_CACHE_SECONDS = 600

# 允许的排序字段：白名单之外的写法一律回落到默认值，避免把用户输入拼进 order by
SORT_FIELDS = {
    "last_seen": "最近发生时间",
    "first_seen": "首次发生时间",
    "count": "关联次数",
    "risk_score": "风险分",
}
DEFAULT_SORT_FIELD = "last_seen"



@router.get("", response_model=SearchResult, summary="查询告警列表")
async def list_alerts(
    status_: str | None = Query(default=None, alias="status", description="open/acknowledged/closed"),
    severity: str | None = None,
    rule_id: str | None = None,
    src_ip: str | None = None,
    host: str | None = None,
    user: str | None = None,
    keyword: str | None = Query(default=None, description="按告警名称/描述模糊搜索"),
    time_from: str | None = Query(default=None, alias="from"),
    time_to: str | None = Query(default=None, alias="to"),
    page: int = Query(default=1, ge=1),
    size: int = Query(default=20, ge=1, le=200),
    sort: str = Query(default=DEFAULT_SORT_FIELD, description="排序字段：last_seen/first_seen/count/risk_score"),
    order: str = Query(default="desc", pattern="^(asc|desc)$", description="排序方向：asc/desc"),
    min_risk: float | None = Query(default=None, ge=0, description="只看风险分不低于该值的告警"),
    silenced: bool | None = Query(
        default=False,
        description="静默筛选：false（默认）只看正常告警，true 只看静默栏，不传/忽略则全看",
    ),
    operator: str = Depends(require_api_token),
) -> dict[str, Any]:
    """按条件分页查询告警，默认按最近发生时间倒序。"""
    sort_field = sort if sort in SORT_FIELDS else DEFAULT_SORT_FIELD
    order_by: list[dict[str, Any]] = [{sort_field: {"order": order}}]
    if sort_field != DEFAULT_SORT_FIELD:
        # 次数/首次时间可能大量并列，补一个稳定次序，避免翻页时同一条重复出现
        order_by.append({DEFAULT_SORT_FIELD: {"order": "desc"}})
    filters: list[dict[str, Any]] = []
    for field, value in (
        ("status", status_),
        ("severity", severity),
        ("rule_id", rule_id),
        ("src_ip", src_ip),
        ("host", host),
        ("user", user),
    ):
        if value:
            filters.append({"term": {field: value}})
    if time_filter := time_range_filter("last_seen", parse_time(time_from), parse_time(time_to)):
        filters.append(time_filter)
    if min_risk is not None:
        filters.append({"range": {"risk_score": {"gte": min_risk}}})
    if silenced is False:
        # 默认列表不含静默告警：被静默的告警只是「不提醒」，仍可在静默栏查看
        filters.append({"bool": {"must_not": [{"term": {"silenced": True}}]}})
    elif silenced is True:
        filters.append({"term": {"silenced": True}})
    # 数据范围：非管理员只能看到分配给自己负责的主机
    scope = host_filter(operator, host)
    if scope:
        filters.append(scope)

    must: list[dict[str, Any]] = []
    if keyword:
        must.append(
            {
                "multi_match": {
                    "query": keyword,
                    "fields": ["rule_name", "description"],
                    "operator": "and",
                }
            }
        )

    try:
        resp = await state.storage.search(
            index=state.storage.alert_index,
            query={"bool": {"filter": filters, "must": must}},
            sort=order_by,
            page=page,
            size=parse_page(size),
        )
    except ValueError as exc:
        # 深分页超限（ES from+size 上限）是请求参数问题，回 400 更有意义
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    items = [{"id": hit["_id"], **hit["_source"]} for hit in resp["hits"]["hits"]]
    return {"total": resp["hits"]["total"]["value"], "items": items}


@router.get("/{alert_id}", summary="告警详情")
async def get_alert(alert_id: str, operator: str = Depends(require_api_token)) -> dict[str, Any]:
    """获取单条告警详情（含原始日志样本）。"""
    alert = await state.storage.get_doc(state.storage.alert_index, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="告警不存在")
    require_host_access(operator, alert.get("host"))
    return alert


@router.patch("/{alert_id}", summary="更新告警状态")
async def update_alert(
    alert_id: str, payload: AlertUpdate, operator: str = Depends(require_operator)
) -> dict[str, Any]:
    """更新告警处理状态与备注（open/acknowledged/closed）。"""
    alert = await state.storage.get_doc(state.storage.alert_index, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="告警不存在")
    require_host_access(operator, alert.get("host"))
    patch: dict[str, Any] = {"updated_at": datetime.now(timezone.utc).isoformat()}
    if payload.status:
        patch["status"] = payload.status
    if payload.comment is not None:
        patch["ack_comment"] = payload.comment
    await state.storage.update_alert(alert_id, patch)
    return await state.storage.get_doc(state.storage.alert_index, alert_id)


@router.post("/bulk", summary="批量更新告警状态")
async def bulk_update(
    payload: BulkAlertUpdate, operator: str = Depends(require_operator)
) -> dict[str, Any]:
    """批量修改告警状态，用于一键处理同类告警（id 列表由存储层分块处理）。

    非管理员只能批量处理自己负责的主机的告警，越权 ID 会被忽略。
    """
    ids = list(payload.ids)
    if operator != "__api_token__" and state.system is not None:
        role = state.system.role_of(operator)
        if role != "admin":
            allowed: list[str] = []
            for alert_id in ids:
                alert = await state.storage.get_doc(state.storage.alert_index, alert_id)
                if alert and _can_access(operator, alert.get("host")):
                    allowed.append(alert_id)
            ids = allowed
    if not ids:
        return {"updated": 0}
    query = {"terms": {"_id": ids}}
    script = {
        "source": "ctx._source.status = params.status; ctx._source.updated_at = params.now;",
        "lang": "painless",
        "params": {"status": payload.status, "now": datetime.now(timezone.utc).isoformat()},
    }
    updated = await state.storage.update_by_query(state.storage.alert_index, query, script)
    return {"updated": updated}


@router.post("/purge", summary="清空全部告警", dependencies=[Depends(require_admin)])
async def purge_alerts() -> dict[str, Any]:
    """一次性清空全部告警记录，返回被清除的告警条数与随同清理的 AI 研判条数。

    与「清空全部日志」不同的是这个操作方向相反：日志库不受影响，只删告警。
    还需要同时处理两处派生状态，否则清空后会出问题：

    * 聚合器内存里的冷却表保存着「已有告警 ID」，不重置的话后续命中会对
      已不存在的告警做增量更新，增量失败后事件被静默丢弃；
    * AI 研判结果按 alert_id 存放在系统库，告警删掉后会变成查不到的孤儿记录。
    """
    removed = await state.storage.purge_alerts()
    if state.aggregator is not None:
        state.aggregator.reset()
    analyses = state.system.purge_all_analyses() if state.system is not None else 0
    logger.info("已清空全部告警：告警 %s 条，AI 研判 %s 条", removed, analyses)
    return {"deleted": removed, "analyses": analyses}


# ---------------------------------------------------------------- AI 研判


def _ai_ready() -> ai.AIConfig:
    """取出可用的 AI 配置，未启用或信息不全时抛出可直接展示的错误。"""
    if state.system is None:
        raise HTTPException(status_code=503, detail="系统尚未初始化完成，请稍后重试")
    config = state.ai if state.ai is not None else ai.load_config(state.system)
    state.ai = config
    if not config.enabled:
        raise HTTPException(
            status_code=400, detail="AI 分析功能未启用，请到「系统设置 → AI 分析」中配置并开启"
        )
    if not config.effective_base_url or not config.effective_model:
        raise HTTPException(status_code=400, detail="AI 配置不完整，请填写接口地址与模型名称")
    if not config.api_key and config.provider != "ollama":
        raise HTTPException(status_code=400, detail="AI 配置缺少 API Key，请到「系统设置 → AI 分析」中填写")
    return config


async def _load_alert(alert_id: str) -> dict[str, Any]:
    """读取告警文档，不存在时 404。"""
    alert = await state.storage.get_doc(state.storage.alert_index, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="告警不存在")
    return alert


def _require_firewall() -> FirewallManager:
    """取出防火墙管理器；未初始化时 503。"""
    if state.firewall is None:
        raise HTTPException(status_code=503, detail="系统尚未初始化完成，请稍后重试")
    return state.firewall


def _active_ban_for(ip: str, hostname: str | None = None) -> dict[str, Any] | None:
    """在生效中的封禁列表里找这个 IP；给出主机时只找该主机上的封禁。"""
    if not ip or state.system is None:
        return None
    rows = state.system.active_firewall_bans(hostname=hostname) if hostname else state.system.active_firewall_bans()
    for row in rows:
        if row.get("ip") == ip:
            return format_ban_row(row)
    return None


@router.get("/{alert_id}/analysis", summary="查看该告警的历史 AI 研判")
async def get_analysis(
    alert_id: str, limit: int = Query(default=5, ge=1, le=20), operator: str = Depends(require_api_token)
) -> dict[str, Any]:
    """返回某条告警最近一次的研判结果与历史记录（不会触发新的模型调用）。"""
    if state.system is None:
        raise HTTPException(status_code=503, detail="系统尚未初始化完成，请稍后重试")
    alert = await _load_alert(alert_id)
    require_host_access(operator, alert.get("host"))
    history = state.system.analysis_history(alert_id, limit)
    return {"alert_id": alert_id, "latest": history[0] if history else None, "history": history}


@router.post("/{alert_id}/analyze", summary="用 AI 分析这一条告警")
async def analyze_alert(
    alert_id: str,
    force: bool = Query(default=False, description="忽略缓存，强制重新分析"),
    operator: str = Depends(require_operator),
) -> dict[str, Any]:
    """把「这一条告警」连同有限条日志样本发给大模型，返回研判结论。

    只分析当前告警，不会把其它告警或整库日志发送出去；结果会落库以便复查。
    默认 10 分钟内重复点击直接复用上次结果（force=true 可跳过缓存）。
    """
    config = _ai_ready()
    alert = await _load_alert(alert_id)
    require_host_access(operator, alert.get("host"))

    assert state.system is not None
    role = state.system.role_of(operator) or "operator"
    try:
        user_config, config_source = ai.resolve_for_user(state.system, config, operator, role)
    except ai.AIError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    if not force:
        cached = state.system.latest_analysis(alert_id)
        if cached:
            try:
                created = datetime.fromisoformat(cached["created_at"])
            except (TypeError, ValueError):
                created = None
            same_source = (cached.get("config_source") or "admin") == config_source
            same_actor = cached.get("operator") == operator
            if (
                created
                and same_source
                and same_actor
                and datetime.now(timezone.utc) - created < timedelta(seconds=ANALYSIS_CACHE_SECONDS)
            ):
                return {**cached, "alert_id": alert_id, "cached": True}

    prompt = ai.build_prompt(alert, user_config)
    gate = state.ai_gate or ai.AnalysisGate()
    state.ai_gate = gate
    try:
        async with gate:
            content = await ai.complete(user_config, prompt)
    except ai.AIError as exc:
        logger.warning("AI 分析告警 %s 失败：%s", alert_id, exc)
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    saved = state.system.store_analysis(
        alert_id, user_config.effective_model, operator, content, config_source=config_source
    )
    logger.info(
        "AI 分析完成：告警=%s 模型=%s 操作人=%s 配置来源=%s",
        alert_id, user_config.effective_model, operator, config_source,
    )
    return {**saved, "alert_id": alert_id, "cached": False}


@router.delete(
    "/{alert_id}/analysis",
    summary="删除该告警的 AI 研判记录",
    dependencies=[Depends(require_admin)],
)
async def delete_analysis(alert_id: str) -> dict[str, Any]:
    """删除某条告警的全部 AI 研判记录。"""
    if state.system is None:
        raise HTTPException(status_code=503, detail="系统尚未初始化完成，请稍后重试")
    removed = state.system.purge_analyses(alert_id)
    return {"deleted": removed}


@router.get("/{alert_id}/firewall", summary="查看该告警源 IP 的封禁状态")
async def get_alert_firewall(
    alert_id: str, operator: str = Depends(require_api_token)
) -> dict[str, Any]:
    """返回该告警源 IP 当前是否处于封禁中，供详情页展示按钮状态。"""
    firewall = _require_firewall()
    alert = await _load_alert(alert_id)
    require_host_access(operator, alert.get("host"))
    src_ip = str(alert.get("src_ip") or "")
    host = str(alert.get("host") or "").strip()
    banned = _active_ban_for(src_ip, host if host else None)
    status = await firewall.status()
    agents = status.get("agents") or []
    target = next((a for a in agents if a.get("hostname") == host), None)
    available = bool(target and target.get("online") and target.get("firewalls"))
    return {
        "src_ip": src_ip,
        "hostname": host,
        "banned": banned is not None,
        "ban": banned,
        "enabled": bool(status["config"]["enabled"]),
        "dry_run": bool(status["config"]["dry_run"]),
        "provider_label": "、".join(target.get("firewalls") or []) if target else "",
        "available": available,
    }


@router.post("/{alert_id}/ban", summary="封禁该告警的源 IP")
async def ban_alert_source(
    alert_id: str,
    payload: AlertBanRequest | None = None,
    operator: str = Depends(require_operator),
) -> dict[str, Any]:
    """在告警详情页一键封禁源 IP：向该告警主机的 Agent 下发封禁指令。

    C/S 拆分后服务端不再有本机防火墙：真正的封禁动作由被监控主机上的 Agent 执行，
    服务端只负责排队指令并等待 Agent 回报结果。
    """
    firewall = _require_firewall()
    alert = await _load_alert(alert_id)
    require_host_access(operator, alert.get("host"))
    src_ip = str(alert.get("src_ip") or "").strip()
    if not src_ip:
        raise HTTPException(status_code=400, detail="该告警没有源 IP，无法封禁")
    host = str(alert.get("host") or "").strip()
    if not host:
        raise HTTPException(status_code=400, detail="该告警没有主机信息，无法指定执行封禁的 Agent")
    options = payload or AlertBanRequest()
    reason = (options.reason or "").strip() or f"告警处置：{alert.get('rule_name') or alert_id}"
    try:
        result = await firewall.request_ban(
            host,
            src_ip,
            seconds=options.seconds,
            reason=reason,
            rule_id=str(alert.get("rule_id") or ""),
            alert_id=alert_id,
            operator=operator,
            respect_dry_run=False,
        )
    except FirewallError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    logger.info("%s 从告警 %s 向主机 %s 的 Agent 下发封禁指令 %s", operator, alert_id, host, src_ip)
    return {
        "message": f"已向主机 {host} 的 Agent 下发封禁指令（{src_ip}），等待执行结果",
        "mode": "agent",
        "hostname": host,
        "command_id": result.get("command_id"),
        "ban": {
            "ip": src_ip,
            "hostname": host,
            "reason": reason,
            "provider": result.get("provider"),
            "status": result.get("status"),
            "expires_at": result.get("expires_at"),
        },
    }


@router.delete(
    "/{alert_id}/ban",
    summary="解封该告警的源 IP",
)
async def unban_alert_source(alert_id: str, operator: str = Depends(require_operator)) -> dict[str, Any]:
    """解封该告警源 IP：向该告警主机的 Agent 下发解封指令。"""
    firewall = _require_firewall()
    alert = await _load_alert(alert_id)
    require_host_access(operator, alert.get("host"))
    src_ip = str(alert.get("src_ip") or "").strip()
    if not src_ip:
        raise HTTPException(status_code=400, detail="该告警没有源 IP")
    host = str(alert.get("host") or "").strip()
    if not host:
        raise HTTPException(status_code=400, detail="该告警没有主机信息，无法指定执行解封的 Agent")
    try:
        result = await firewall.request_unban(host, src_ip, reason="告警处置解封", operator=operator)
    except FirewallError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    logger.info("%s 从告警 %s 向主机 %s 的 Agent 下发解封指令 %s", operator, alert_id, host, src_ip)
    return {
        "message": f"已向主机 {host} 的 Agent 下发解封指令（{src_ip}）",
        "mode": "agent",
        "hostname": host,
        "command_id": result.get("command_id"),
    }


