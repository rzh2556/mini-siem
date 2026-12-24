"""Agent 控制通道接口（服务端）。

C/S 架构下，被监控主机上的 Agent 主动轮询服务端：
- ``POST /agent/heartbeat``：登记/刷新 Agent（主机名/版本/平台/能力/本机可用防火墙/权限）；
- ``POST /agent/commands/{id}/result``：回报某条指令的执行结果。

Agent 复用 ``X-Agent-Token`` 鉴权（与 /ingest 同一个采集令牌）。
服务端**不执行任何本机防火墙命令**：封禁/解封都只是把指令排队，等 Agent 拉取执行。
"""
from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from app.api.utils import require_agent_token
from app.state import state

router = APIRouter(prefix="/agent", tags=["Agent 控制"])


class AgentHeartbeat(BaseModel):
    """Agent 心跳/注册入参。"""

    agent_id: str = Field(min_length=1, max_length=128)
    hostname: str = Field(min_length=1, max_length=255)
    version: str = Field(default="", max_length=64)
    platform: str = Field(default="", max_length=128)
    capabilities: list[str] = Field(default_factory=list, max_length=50)
    firewalls: list[str] = Field(default_factory=list, max_length=20)
    privileged: bool = False
    # Agent 本机资产/端口采集（hostname、ips、mac、os、kernel、uptime、ports 等）
    assets: dict[str, Any] = Field(default_factory=dict)
    # Agent 当前已应用的远程配置版本（可选，便于服务端确认是否下发成功）
    config_version: int = Field(default=0, ge=0)


class AgentCommandResult(BaseModel):
    """Agent 回报执行结果入参。"""

    agent_id: str = Field(min_length=1, max_length=128)
    status: str = Field(default="done", pattern="^(done|failed)$")
    result: dict[str, Any] = Field(default_factory=dict)


def _require_system():
    """取系统库（Agent 注册表与指令队列都在里面）。"""
    if state.system is None:
        raise HTTPException(status_code=503, detail="系统尚未初始化完成，请稍后重试")
    return state.system


@router.post(
    "/heartbeat",
    summary="Agent 心跳（登记并拉取待执行指令）",
    dependencies=[Depends(require_agent_token)],
)
async def agent_heartbeat(payload: AgentHeartbeat, request: Request) -> dict[str, Any]:
    """Agent 定期上报自身信息并拉取留给它的指令。"""
    system = _require_system()
    client_ip = request.client.host if request.client else ""
    await asyncio.to_thread(
        system.register_agent,
        payload.agent_id,
        payload.hostname,
        version=payload.version,
        platform=payload.platform,
        capabilities=payload.capabilities,
        firewalls=payload.firewalls,
        privileged=payload.privileged,
        ip=client_ip,
        assets=payload.assets,
    )
    agent = await asyncio.to_thread(system.get_agent, payload.agent_id) or {}
    commands = await asyncio.to_thread(system.pending_agent_commands, payload.agent_id)
    # 远程配置（管理员在服务端设置；空对象表示使用 Agent 本地 config.yml）
    remote_config = agent.get("config") or {}
    return {
        "ok": True,
        "commands": commands,
        "config": remote_config,
        "config_version": int(agent.get("config_version") or 0),
    }


@router.post(
    "/commands/{cmd_id}/result",
    summary="Agent 回报指令执行结果",
    dependencies=[Depends(require_agent_token)],
)
async def agent_command_result(cmd_id: str, payload: AgentCommandResult) -> dict[str, Any]:
    """Agent 回报某条指令的执行结果；成功封禁/解封会同步落到封禁记录。"""
    system = _require_system()
    record = await asyncio.to_thread(
        system.finish_agent_command, cmd_id, payload.agent_id, payload.status, payload.result
    )
    if record is None:
        raise HTTPException(status_code=404, detail="指令不存在或不属于该 Agent")
    if state.firewall is not None:
        try:
            await state.firewall.record_agent_result(record)
        except Exception as exc:  # noqa: BLE001 - 记录失败不应影响 Agent 收到回执
            import logging

            logging.getLogger(__name__).warning("记录 Agent 执行结果失败：%s", exc)
    return {"ok": True, "command": record}
