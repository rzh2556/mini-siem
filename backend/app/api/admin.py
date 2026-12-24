"""管理后台接口：运行参数查看/修改、采集令牌重置、系统信息、AI 分析配置。"""
from __future__ import annotations

import asyncio
import logging
import platform
import secrets
import socket
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.utils import require_admin
from app.config import settings
from app.engine import ai
from app.engine import geoip as geo_engine
from app.engine.firewall import FirewallError, FirewallManager, format_ban_row
from app.engine.risk import RiskParams
from app.models.schemas import (
    AIConfigUpdate,
    AITestRequest,
    AuditList,
    FirewallBanRequest,
    FirewallConfigUpdate,
    GeoConfigUpdate,
    GeoTestRequest,
    SettingsUpdate,
    UserCreate,
    UserInfo,
    UserList,
    UserUpdate,
)
from app.state import state
from app.system.env_file import default_env_path, update_env_file
from app.system.store import EDITABLE_SETTINGS
from app.version import get_version_info

router = APIRouter(prefix="/admin", tags=["管理后台"], dependencies=[Depends(require_admin)])

logger = logging.getLogger(__name__)

# 修改后需要重启服务才能完全生效的配置项（其余保存后即时生效）
RESTART_REQUIRED_KEYS = {"cors_origins", "geoip_db_path"}
_VALID_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
_PROCESS_STARTED_AT = time.time()


def _current_settings() -> dict[str, Any]:
    """读取当前运行参数（含后台覆盖后的实时值）。"""
    return {key: getattr(settings, key) for key in EDITABLE_SETTINGS}


def _read_only_settings() -> dict[str, Any]:
    """读取不允许在后台直接修改、只能通过部署配置调整的参数（仅展示）。"""
    return {
        "storage_backend": settings.storage_backend,
        "sqlite_path": settings.sqlite_path,
        "es_url": settings.es_url,
        "frontend_dist": settings.frontend_dist or "",
        "rules_dir": settings.rules_dir,
        "system_db_path": settings.system_db_path,
        "ops_db_path": settings.ops_db_path,
        "admin_username": settings.admin_username,
        "token_expire_hours": settings.token_expire_hours,
    }


def _file_size(path_text: str) -> int:
    """统计数据库文件及其 WAL 文件的总字节数，路径不存在时返回 0。"""
    path = Path(path_text)
    total = 0
    for suffix in ("", "-wal", "-shm"):
        target = Path(str(path) + suffix)
        if target.exists():
            total += target.stat().st_size
    return total


@router.get("/settings", summary="获取系统运行参数")
async def get_settings() -> dict[str, Any]:
    """返回可编辑参数当前值、只读部署参数，以及需重启生效的键名列表。"""
    return {
        "editable": _current_settings(),
        "read_only": _read_only_settings(),
        "restart_required_keys": sorted(RESTART_REQUIRED_KEYS),
    }


@router.put("/settings", summary="保存系统运行参数")
async def update_settings(payload: SettingsUpdate) -> dict[str, Any]:
    """保存运行参数：能热生效的立即生效，部分参数提示需重启。"""
    assert state.system is not None
    changes = payload.model_dump(exclude_none=True)
    if "log_level" in changes and changes["log_level"].upper() not in _VALID_LOG_LEVELS:
        changes["log_level"] = "INFO"
    # 采集令牌不允许被改成空值：require_agent_token 对空令牌是 fail-closed 的，
    # 一旦保存空值会让所有 Agent 立即失效（且原因不明显）。
    if "agent_token" in changes and not str(changes["agent_token"]).strip():
        raise HTTPException(
            status_code=400, detail="Agent 采集令牌不能为空，如需更换请使用「重新生成令牌」"
        )

    restart_hint = False
    for key, value in changes.items():
        setattr(settings, key, value)
        state.system.set_value(key, value)
        if key in RESTART_REQUIRED_KEYS:
            restart_hint = True

    # ---- 热生效到运行期组件 ----
    if state.aggregator is not None:
        if "alert_cooldown" in changes:
            state.aggregator.cooldown = settings.alert_cooldown
        if "min_alert_severity" in changes:
            state.aggregator.min_severity = settings.min_alert_severity
        if "ip_whitelist" in changes:
            state.aggregator.whitelist = settings.whitelist_ips
        if "ignore_internal_src" in changes:
            state.aggregator.ignore_internal = settings.ignore_internal_src
    if state.geoip is not None:
        if "geoip_online_fallback" in changes:
            state.geoip.online_fallback = settings.geoip_online_fallback
        if "geoip_offline_only" in changes:
            state.geoip.offline_only = settings.geoip_offline_only
        if "geoip_prefer_online" in changes:
            state.geoip.prefer_online = settings.geoip_prefer_online
    if "log_level" in changes:
        logging.getLogger().setLevel(getattr(logging, settings.log_level.upper(), logging.INFO))
    # 资产自动发现：热切换调度器，无需重启
    if "asset_auto_discovery" in changes and state.asset_discovery is not None:
        state.asset_discovery.set_enabled(settings.asset_auto_discovery)
    # 风险评分参数：热更新聚合器持有的权重（只影响之后新产生的告警，历史告警保留原口径）
    if state.aggregator is not None and any(
        key in changes
        for key in ("risk_half_life_hours", "risk_severity_weights", "risk_importance_weights")
    ):
        state.aggregator.risk_params = RiskParams.from_settings(settings)

    # 同步回写 .env：方便直接在文件中查看与备份；不可写时仅记录日志，不影响系统库中的保存结果
    env_written = update_env_file(default_env_path(), changes)

    logger.info("管理员更新了 %d 项运行参数：%s", len(changes), ", ".join(changes))
    hints = ["配置已保存"]
    if env_written:
        hints.append("已同步到 .env")
    if restart_hint:
        hints.append("部分参数需重启服务后生效")
    if "agent_ingest_enabled" in changes:
        hints.append(
            "Agent 自动采集已开启" if settings.agent_ingest_enabled else "Agent 自动采集已关闭，采集接口暂停接收上报"
        )
    return {
        "message": "，".join(hints),
        "restart_required": restart_hint,
        "editable": _current_settings(),
    }


@router.post("/agent-token/regenerate", summary="重新生成 Agent 采集令牌")
async def regenerate_agent_token() -> dict[str, str]:
    """生成新的随机采集令牌并立即生效，旧令牌同时失效。"""
    assert state.system is not None
    token = secrets.token_urlsafe(32)
    settings.agent_token = token
    state.system.set_value("agent_token", token)
    # 同步回写 .env，避免重启后又用回旧令牌
    update_env_file(default_env_path(), {"agent_token": token})
    logger.info("管理员重新生成了 Agent 采集令牌")
    return {"agent_token": token, "message": "新令牌已生效，请同步更新各 Agent 的 config.yml"}


@router.get("/audit", response_model=AuditList, summary="查询操作审计")
async def list_audit(
    page: int = Query(default=1, ge=1),
    size: int = Query(default=50, ge=1, le=200),
    username: str | None = None,
    domain: str | None = None,
    method: str | None = None,
    keyword: str | None = Query(default=None, description="路径 / 详情 / 动作模糊搜索"),
    days: int = Query(default=7, ge=1, le=3650, description="只查最近 N 天"),
) -> dict[str, Any]:
    """分页查询写操作审计记录（从新到旧）。"""
    if state.assets is None:
        raise HTTPException(status_code=503, detail="审计库尚未就绪")
    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    total, items = await asyncio.to_thread(
        state.assets.query_audit,
        page=page,
        size=size,
        username=username,
        domain=domain,
        method=method,
        keyword=keyword,
        since=since,
    )
    return {"total": total, "items": items}


@router.delete("/audit", summary="清理操作审计")
async def purge_audit(
    days: int = Query(default=0, ge=0, le=3650, description="保留最近 N 天，0 表示全部清空"),
    operator: str = Depends(require_admin),
) -> dict[str, Any]:
    """按保留期清理审计记录（清理动作本身也会被记入审计）。"""
    if state.assets is None:
        raise HTTPException(status_code=503, detail="审计库尚未就绪")
    before = (
        (datetime.now(timezone.utc) - timedelta(days=days)).isoformat() if days else None
    )
    removed = await asyncio.to_thread(state.assets.purge_audit, before)
    logger.info("管理员 %s 清理了 %s 条审计记录（保留 %s 天）", operator, removed, days)
    return {"deleted": removed}


@router.get("/system", summary="获取系统信息")
async def system_info() -> dict[str, Any]:
    """返回版本、主机、运行时长、存储状态与数据库占用等运维信息。"""
    storage_ok = await state.storage.ping() if state.storage else False
    info = get_version_info()
    return {
        "version": info.version,
        "base_version": info.base,
        "commit": info.commit,
        "commit_date": info.commit_date,
        **({"dirty": True} if info.dirty else {}),
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "backend": settings.storage_backend,
        "storage_ok": storage_ok,
        "rules_loaded": len(state.loader.rules) if state.loader else 0,
        "rules_enabled": len(state.engine.rules) if state.engine else 0,
        "uptime_seconds": int(time.time() - _PROCESS_STARTED_AT),
        "business_db_bytes": _file_size(settings.sqlite_path),
        "system_db_bytes": _file_size(settings.system_db_path),
        "server_time": time.strftime("%Y-%m-%d %H:%M:%S %z"),
    }


# ---------------------------------------------------------------- AI 分析配置


def _require_ai_state() -> tuple[Any, ai.AIConfig]:
    """取出系统库与当前 AI 配置，未初始化时回 503。"""
    if state.system is None:
        raise HTTPException(status_code=503, detail="系统尚未初始化完成，请稍后重试")
    if state.ai is None:
        state.ai = ai.load_config(state.system)
    return state.system, state.ai


@router.get("/ai", summary="获取 AI 分析配置")
async def get_ai_config() -> dict[str, Any]:
    """返回 AI 开关、掩码后的密钥、服务商预设与是否可直接使用。"""
    _, config = _require_ai_state()
    return {
        "config": config.public(),
        "providers": [
            {
                "key": key,
                "label": preset.label,
                "base_url": preset.base_url,
                "model": preset.model,
                "protocol": preset.protocol,
            }
            for key, preset in ai.PROVIDERS.items()
        ],
    }


@router.put("/ai", summary="保存 AI 分析配置")
async def update_ai_config(payload: AIConfigUpdate) -> dict[str, Any]:
    """增量保存 AI 配置；api_key 传空串表示清空，未传表示保持原值。"""
    system, config = _require_ai_state()
    changes = payload.model_dump(exclude_unset=True)
    updated = ai.apply_update(config, changes)
    if updated.enabled and not updated.effective_base_url:
        raise HTTPException(status_code=400, detail="启用 AI 分析前必须填写接口地址（base_url）")
    if updated.enabled and not updated.effective_model:
        raise HTTPException(status_code=400, detail="启用 AI 分析前必须填写模型名称")
    ai.save_config(system, updated)
    state.ai = updated
    logger.info(
        "管理员更新了 AI 配置：启用=%s 服务商=%s 模型=%s 密钥=%s",
        updated.enabled,
        updated.provider,
        updated.effective_model,
        "已设置" if updated.api_key else "未设置",
    )
    return {"message": "AI 配置已保存", "config": updated.public()}


@router.post("/ai/test", summary="测试 AI 接口连通性")
async def test_ai_config(payload: AITestRequest) -> dict[str, Any]:
    """用当前（或请求中携带的）配置真实调用一次模型，验证地址/密钥/模型名。"""
    _, config = _require_ai_state()
    merged = ai.apply_update(config, payload.model_dump(exclude_unset=True))
    if not merged.effective_base_url:
        raise HTTPException(status_code=400, detail="请先填写接口地址（base_url）")
    if not merged.effective_model:
        raise HTTPException(status_code=400, detail="请先填写模型名称")
    started = time.monotonic()
    prompt = "这是一次连通性测试。请只回复四个字：连通性正常。"
    # 走全局并发闸门：连通性测试同样会打真实模型额度，自己另起一个闸门会绕过限流
    gate = state.ai_gate or ai.AnalysisGate()
    state.ai_gate = gate
    try:
        async with gate:
            text = await ai.complete(merged, prompt, timeout=min(merged.timeout_seconds, 30))
    except ai.AIError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    elapsed = round(time.monotonic() - started, 2)
    logger.info("AI 连通性测试成功：模型=%s 用时=%ss", merged.effective_model, elapsed)
    return {
        "ok": True,
        "elapsed_seconds": elapsed,
        "model": merged.effective_model,
        "reply": text[:200],
        "message": f"连通正常（{elapsed} 秒）",
    }


@router.delete("/ai", summary="清空 AI 分析配置")
async def reset_ai_config() -> dict[str, Any]:
    """清空 AI 配置（含密钥），并删除全部历史分析结果。"""
    system, _ = _require_ai_state()
    ai.save_config(system, ai.AIConfig())
    state.ai = ai.AIConfig()
    removed = system.purge_all_analyses()
    logger.warning("管理员清空了 AI 配置与 %s 条历史分析结果", removed)
    return {
        "message": f"AI 配置与 {removed} 条历史分析结果已清空",
        "config": state.ai.public(),
    }


# ---------------------------------------------------------------- 防火墙封禁


def _require_firewall() -> FirewallManager:
    """取出防火墙管理器，未初始化时回 503。"""
    if state.firewall is None:
        raise HTTPException(status_code=503, detail="系统尚未初始化完成，请稍后重试")
    return state.firewall


@router.get("/firewall", summary="获取防火墙封禁状态")
async def get_firewall() -> dict[str, Any]:
    """返回配置、各主机 Agent 状态与当前生效的封禁列表（服务端不执行防火墙）。"""
    manager = _require_firewall()
    status = await manager.status()
    status["bans"] = [format_ban_row(row) for row in status.get("active_bans", [])]
    status.pop("active_bans", None)
    status["history"] = [
        format_ban_row(row) for row in state.system.firewall_ban_history(limit=50)  # type: ignore[union-attr]
    ]
    return status


@router.put("/firewall", summary="保存防火墙封禁配置")
async def update_firewall(payload: FirewallConfigUpdate) -> dict[str, Any]:
    """增量保存封禁策略（默认关闭；封禁动作由 Agent 执行，服务端不再有演练模式）。"""
    manager = _require_firewall()
    changes = payload.model_dump(exclude_none=True)
    try:
        config = manager.save_config(changes)
    except FirewallError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    hints: list[str] = ["封禁策略已保存"]
    if config["enabled"]:
        logger.warning("防火墙自动封禁已启用，最低等级=%s", config["min_severity"])
    if not config["enabled"]:
        hints.append("当前为关闭状态，不会封禁任何 IP")
    elif config.get("dry_run"):
        hints.append("当前为只记录模式（演练）：只写记录，不向 Agent 下发")
    if config.get("provider") and config["provider"] != "auto":
        hints.append(f"防火墙实现：{config['provider']}")
    return {"message": "，".join(hints), "config": config}


@router.post("/firewall/detect", summary="刷新 Agent 防火墙能力")
async def detect_firewall() -> dict[str, Any]:
    """服务端没有本机防火墙；此接口返回各主机 Agent 上报的可用防火墙能力。"""
    manager = _require_firewall()
    providers = manager.providers(force=True)
    online = [item for item in providers if item["available"]]
    return {
        "providers": providers,
        "available": [item["name"] for item in online],
        "message": (
            f"{len(online)} 台主机 Agent 在线且具备防火墙能力"
            if online
            else "没有在线且具备防火墙能力的 Agent：请确认目标主机已安装并运行 Agent"
        ),
    }


@router.get("/firewall/bans", summary="获取封禁记录")
async def list_firewall_bans(limit: int = 100) -> dict[str, Any]:
    """返回生效中的封禁与最近的历史记录（按主机归属）。"""
    _require_firewall()
    limit = max(1, min(limit, 500))
    active = [format_ban_row(row) for row in state.system.active_firewall_bans()]  # type: ignore[union-attr]
    history = [
        format_ban_row(row) for row in state.system.firewall_ban_history(limit=limit)  # type: ignore[union-attr]
    ]
    return {"active": active, "history": history, "provider": "agent"}


@router.post("/firewall/bans", summary="向主机 Agent 下发封禁指令")
async def create_firewall_ban(
    payload: FirewallBanRequest, operator: str = Depends(require_admin)
) -> dict[str, Any]:
    """向指定主机的 Agent 下发封禁指令（内网/回环地址会被拒绝）。"""
    manager = _require_firewall()
    if not payload.hostname:
        raise HTTPException(status_code=400, detail="必须指定 hostname：封禁由目标主机的 Agent 执行")
    try:
        result = await manager.request_ban(
            payload.hostname,
            payload.ip,
            seconds=payload.seconds,
            reason=payload.reason or "手动封禁",
            operator=operator,
            respect_dry_run=False,
        )
    except FirewallError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    logger.info("%s 向主机 %s 的 Agent 下发封禁 %s", operator, payload.hostname, payload.ip)
    return {
        "message": f"已向主机 {payload.hostname} 的 Agent 下发封禁指令（{payload.ip}）",
        "command_id": result.get("command_id"),
        "ban": format_ban_row(result),
    }


@router.delete("/firewall/bans/{ip}", summary="向主机 Agent 下发解封指令")
async def delete_firewall_ban(
    ip: str,
    hostname: str = Query(min_length=1, max_length=255),
    operator: str = Depends(require_admin),
) -> dict[str, Any]:
    """向指定主机的 Agent 下发解封指令并关闭该主机的封禁记录。"""
    manager = _require_firewall()
    try:
        result = await manager.request_unban(hostname, ip, reason="手动解封", operator=operator)
    except FirewallError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    logger.info("%s 向主机 %s 的 Agent 下发解封 %s", operator, hostname, ip)
    return {
        "message": f"已向主机 {hostname} 的 Agent 下发解封指令（{ip}）",
        "command_id": result.get("command_id"),
    }


@router.get("/agents", summary="Agent 列表（在线上报状态）")
async def list_agents() -> dict[str, Any]:
    """返回已注册 Agent 的在线状态、可用防火墙与版本（服务端不探测本机防火墙）。"""
    if state.system is None:
        return {"total": 0, "items": []}
    status = await _require_firewall().status()
    return {"total": len(status["agents"]), "items": status["agents"]}


@router.get("/agents/commands", summary="Agent 指令记录")
async def list_agent_commands(hostname: str | None = None, limit: int = 100) -> dict[str, Any]:
    """返回最近下发给 Agent 的指令及其执行结果（可按主机过滤）。"""
    if state.system is None:
        return {"total": 0, "items": []}
    items = state.system.list_agent_commands(hostname, max(1, min(limit, 500)))
    return {"total": len(items), "items": items}


@router.put("/agents/{agent_id}/config", summary="设置 Agent 远程配置")
async def set_agent_config(agent_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    """设置某 Agent 的远程配置（采集源启停/采集间隔等），Agent 下次心跳生效。

    支持字段：``sources``（启用的采集源名称列表，空=全部按本地配置）、
    ``interval``（采集间隔秒）、``max_bytes_per_round``、``max_events_per_round``、
    ``upgrade``（`{version, url, sha256}` 自升级指令，可选）。
    """
    if state.system is None:
        raise HTTPException(status_code=503, detail="系统尚未初始化完成")
    allowed = {"sources", "interval", "max_bytes_per_round", "max_events_per_round", "upgrade"}
    config = {key: value for key, value in (payload or {}).items() if key in allowed and value is not None}
    try:
        agent = state.system.set_agent_config(agent_id, config)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"message": "远程配置已保存，Agent 下次心跳生效", "config": agent.get("config"), "config_version": agent.get("config_version")}


@router.delete("/agents/{agent_id}/config", summary="清除 Agent 远程配置")
async def clear_agent_config(agent_id: str) -> dict[str, Any]:
    """清除某 Agent 的远程配置，让 Agent 回到本地 config.yml。"""
    if state.system is None:
        raise HTTPException(status_code=503, detail="系统尚未初始化完成")
    try:
        agent = state.system.clear_agent_config(agent_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"message": "远程配置已清除", "config_version": agent.get("config_version")}


@router.post("/agents/upgrade", summary="向 Agent 下发自升级指令")
async def upgrade_agent(payload: dict[str, Any]) -> dict[str, Any]:
    """给指定主机的 Agent 下发升级：Agent 下载校验后替换自身文件并回报。"""
    if state.system is None:
        raise HTTPException(status_code=503, detail="系统尚未初始化完成")
    hostname = str(payload.get("hostname") or "").strip()
    url = str(payload.get("url") or "").strip()
    sha256 = str(payload.get("sha256") or "").strip()
    version = str(payload.get("version") or "").strip()
    if not hostname or not url or not version:
        raise HTTPException(status_code=400, detail="需要 hostname / url / version（sha256 可选但强烈建议）")
    agent = state.system.agent_for_host(hostname)
    if not agent:
        raise HTTPException(status_code=404, detail=f"主机 {hostname} 没有注册 Agent")
    record = state.system.enqueue_agent_command(
        agent["agent_id"], hostname, "upgrade",
        {"version": version, "url": url, "sha256": sha256}, "admin",
    )
    return {"message": f"已向主机 {hostname} 的 Agent 下发升级指令", "command_id": record.get("id")}


# ---------------------------------------------------------------- 在线 IP 解析


def _require_geoip() -> Any:
    """取出 GeoIP 解析器，未初始化时回 503。"""
    if state.geoip is None:
        raise HTTPException(status_code=503, detail="系统尚未初始化完成，请稍后重试")
    return state.geoip


@router.get("/geoip", summary="获取在线 IP 解析配置")
async def get_geoip_config() -> dict[str, Any]:
    """返回当前在线解析配置（密钥掩码）、预设接口列表与运行状态。"""
    resolver = _require_geoip()
    config = resolver.online
    providers = [
        {
            "name": name,
            "label": item["label"],
            "url_template": item["url_template"],
            "need_key": bool(item.get("need_key")),
            "note": item.get("note", ""),
            "fields": {
                "country": item.get("field_country", ""),
                "country_code": item.get("field_country_code", ""),
                "city": item.get("field_city", ""),
                "lat": item.get("field_lat", ""),
                "lon": item.get("field_lon", ""),
            },
            "coord_order": item.get("coord_order", "latlon"),
            "key_param": item.get("key_param", ""),
            "success_path": item.get("success_path", ""),
            "success_value": item.get("success_value", ""),
        }
        for name, item in geo_engine.ONLINE_PROVIDERS.items()
    ]
    return {
        "config": config.public(),
        "providers": providers,
        "offline_loaded": resolver.offline_loaded(),
        "offline_db": settings.geoip_db_path,
        "online_fallback": resolver.online_fallback,
        "cache_size": resolver.cache_size(),
        "last_error": resolver.last_error,
    }


@router.put("/geoip", summary="保存在线 IP 解析配置")
async def update_geoip_config(payload: GeoConfigUpdate) -> dict[str, Any]:
    """增量保存在线解析配置并立即热生效（清空旧缓存）。"""
    resolver = _require_geoip()
    changes = payload.model_dump(exclude_none=True)
    config = geo_engine.apply_update(resolver.online, changes)
    if config.enabled and not config.is_ready():
        raise HTTPException(
            status_code=400, detail="启用在线解析时，请求地址模板必须包含 {ip} 占位符"
        )
    config = geo_engine.save_config(state.system, config)
    resolver.apply_config(config)
    hints = ["在线 IP 解析配置已保存并生效"]
    if not config.enabled:
        hints.append("在线解析已关闭")
    elif not resolver.online_fallback:
        hints.append("「无离线库时回退在线解析」处于关闭状态，在线配置暂时不会生效")
    return {"message": "，".join(hints), "config": config.public()}


@router.post("/geoip/test", summary="测试解析一个 IP")
async def test_geoip(payload: GeoTestRequest) -> dict[str, Any]:
    """用当前配置（或请求里携带的临时配置）真实解析一个 IP，便于排查字段映射。"""
    resolver = _require_geoip()
    if payload.config is not None:
        changes = payload.config.model_dump(exclude_none=True)
        temp = geo_engine.apply_update(resolver.online, changes)
        if not temp.is_ready():
            raise HTTPException(status_code=400, detail="请求地址模板必须包含 {ip} 占位符")
        return await resolver.test_with(payload.ip, temp, force_online=payload.force_online)
    return await resolver.test(payload.ip, force_online=payload.force_online)


# ---------------- 多用户与主机归属 ----------------


def _require_system():
    """取系统库；未初始化时 503。"""
    if state.system is None:
        raise HTTPException(status_code=503, detail="系统尚未初始化完成，请稍后重试")
    return state.system


def _user_info(row: dict[str, Any], hosts: list[str]) -> UserInfo:
    """把账号行 + 主机归属拼成接口返回结构。"""
    return UserInfo(
        username=row["username"],
        role=row.get("role") or "operator",
        display_name=row.get("display_name"),
        email=row.get("email"),
        admin_ai=bool(row.get("admin_ai", 0)),
        enabled=bool(row.get("enabled", 1)),
        must_change_password=bool(row.get("must_change", 0)),
        created_at=row.get("created_at") or "",
        hosts=hosts,
    )


@router.get("/users", response_model=UserList, summary="账号列表")
async def list_users() -> dict[str, Any]:
    """列出所有账号及其负责的主机（管理员专用）。"""
    system = _require_system()
    items = [_user_info(row, system.user_hosts(row["username"])) for row in system.list_users()]
    return {"items": items}


@router.post("/users", response_model=UserInfo, status_code=201, summary="创建账号")
async def create_user(payload: UserCreate) -> dict[str, Any]:
    """管理员创建新账号并分配负责的主机范围。"""
    system = _require_system()
    try:
        row = system.create_user(
            payload.username,
            payload.password,
            role=payload.role,
            display_name=payload.display_name,
            must_change=payload.must_change_password,
            email=(payload.email or "").strip() or None,
            admin_ai=payload.admin_ai,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    hosts = system.set_user_hosts(payload.username, payload.hosts)
    logger.info("管理员创建账号 %s（角色 %s，负责主机 %s 台）", payload.username, payload.role, len(hosts))
    return _user_info(row, hosts)


@router.patch("/users/{username}", response_model=UserInfo, summary="修改账号")
async def update_user(username: str, payload: UserUpdate) -> dict[str, Any]:
    """修改账号角色 / 显示名 / 启用状态 / 重置密码 / 调整负责主机。"""
    system = _require_system()
    row = system.get_user(username)
    if not row:
        raise HTTPException(status_code=404, detail="账号不存在")
    # 防止把最后一个管理员降级或停用，导致系统无人可管理
    if username == settings.admin_username and (payload.role is not None and payload.role != "admin" or payload.enabled is False):
        raise HTTPException(status_code=400, detail="不能降级或停用内置管理员账号")
    updated = system.update_user(
        username,
        role=payload.role,
        display_name=payload.display_name,
        enabled=payload.enabled,
        email=(payload.email or "").strip() or None if payload.email is not None else None,
        admin_ai=payload.admin_ai,
    )
    if updated is None:
        raise HTTPException(status_code=404, detail="账号不存在")
    if payload.password:
        system.set_password(username, payload.password, must_change=True)
    hosts = system.user_hosts(username)
    if payload.hosts is not None:
        hosts = system.set_user_hosts(username, payload.hosts)
    logger.info("管理员修改了账号 %s", username)
    return _user_info(updated, hosts)


@router.delete("/users/{username}", summary="删除账号")
async def delete_user(username: str) -> dict[str, Any]:
    """删除账号（不能删除内置管理员）。"""
    system = _require_system()
    if username == settings.admin_username:
        raise HTTPException(status_code=400, detail="不能删除内置管理员账号")
    if not system.get_user(username):
        raise HTTPException(status_code=404, detail="账号不存在")
    system.delete_user(username)
    logger.info("管理员删除了账号 %s", username)
    return {"deleted": True}

