"""主机防火墙接口（给负责人 / 只读账号用，按可见主机范围过滤）。

与管理员接口 ``/admin/firewall`` 的区别：
- 这里的读接口对所有登录账号开放，但只返回账号负责主机（``user_hosts``）的 Agent、封禁记录与指令；
- 封禁/解封（``POST /firewall/bans``、``DELETE /firewall/bans/{ip}``）允许 operator 操作**自己负责的主机**；
- 策略配置（开关/等级/时长/实现等）仍只有管理员能改（``/admin/firewall``）。
"""
from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.utils import require_api_token, require_operator
from app.api.scope import require_host_access, visible_hosts
from app.engine.firewall import FirewallError, FirewallManager, format_ban_row, PROVIDER_CHOICES
from app.models.schemas import FirewallBanRequest
from app.state import state

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/firewall", tags=["防火墙"], dependencies=[Depends(require_api_token)])


def _manager() -> FirewallManager:
    if state.firewall is None:
        raise HTTPException(status_code=503, detail="系统尚未初始化完成，请稍后重试")
    return state.firewall


def _host_allowed(operator: str, hostname: str | None) -> bool:
    hosts = visible_hosts(operator)
    if hosts is None:
        return True
    return bool(hostname) and hostname in hosts


@router.get("/status", summary="我的主机防火墙状态与封禁记录")
async def firewall_status(operator: str = Depends(require_api_token)) -> dict[str, Any]:
    """返回策略摘要、我负责主机的 Agent 与封禁记录（按主机范围过滤）。"""
    manager = _manager()
    status = await manager.status()
    hosts = visible_hosts(operator)
    agents = status.get("agents") or []
    if hosts is not None:
        agents = [a for a in agents if a.get("hostname") in hosts]
    active = status.get("active_bans") or []
    history = status.get("history") or []
    if hosts is not None:
        active = [r for r in active if r.get("hostname") in hosts]
        history = [r for r in history if r.get("hostname") in hosts]
    commands = state.system.list_agent_commands(limit=200) if state.system else []
    if hosts is not None:
        commands = [c for c in commands if c.get("hostname") in hosts]
    ban_rows = [format_ban_row(r) for r in active]
    history_rows = [format_ban_row(r) for r in history]
    return {
        "config": status.get("config") or {},
        "enabled": bool(status.get("enabled")),
        "dry_run": bool(status.get("dry_run")),
        "provider_choices": list(PROVIDER_CHOICES),
        "agents": agents,
        "bans": ban_rows,
        "history": history_rows[:50],
        "commands": commands[:50],
        "managed_hosts": hosts,
    }


@router.post("/bans", summary="封禁我负责主机的来源 IP")
async def firewall_ban(
    payload: FirewallBanRequest, operator: str = Depends(require_operator)
) -> dict[str, Any]:
    """向指定主机（必须是本人负责主机）的 Agent 下发封禁指令。"""
    if not payload.hostname:
        raise HTTPException(status_code=400, detail="必须指定 hostname：封禁由目标主机的 Agent 执行")
    require_host_access(operator, payload.hostname)
    manager = _manager()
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


@router.delete("/bans/{ip}", summary="解封我负责主机的 IP")
async def firewall_unban(
    ip: str,
    hostname: str = Query(min_length=1, max_length=255),
    operator: str = Depends(require_operator),
) -> dict[str, Any]:
    """向指定主机（必须是本人负责主机）的 Agent 下发解封指令。"""
    require_host_access(operator, hostname)
    manager = _manager()
    try:
        result = await manager.request_unban(hostname, ip, reason="手动解封", operator=operator)
    except FirewallError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    logger.info("%s 向主机 %s 的 Agent 下发解封 %s", operator, hostname, ip)
    return {
        "message": f"已向主机 {hostname} 的 Agent 下发解封指令（{ip}）",
        "command_id": result.get("command_id"),
    }
