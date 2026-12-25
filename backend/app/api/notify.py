"""预警通知接口：配置渠道、测试连通性、查看运行统计。"""
from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from app.api.utils import require_admin
from app.engine import notify as notify_engine
from app.engine.notify import ALLOWED_HOSTS_ENV
from app.models.schemas import NotifyChannel, NotifyConfigUpdate
from app.state import state
from app.utils.outbound import UrlNotSafeError, validate_outbound_url

router = APIRouter(prefix="/notify", tags=["预警通知"], dependencies=[Depends(require_admin)])

CHANNEL_LABELS = {
    "webhook": "通用 Webhook",
    "email": "邮件",
    "dingtalk": "钉钉机器人",
    "wecom": "企业微信机器人",
    "generic": "通用 HTTP",
}


async def _check_urls(channels: list[dict[str, Any]]) -> None:
    """保存前校验推送地址，把 SSRF 问题挡在配置阶段。"""
    for channel in channels:
        url = channel.get("url")
        if not url:
            continue
        try:
            await asyncio.to_thread(
                validate_outbound_url,
                url,
                allow_env=ALLOWED_HOSTS_ENV,
                label=f"渠道「{channel.get('name') or channel.get('type')}」的推送地址",
            )
        except UrlNotSafeError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


def _notifier():
    """取通知调度器。"""
    if state.notifier is None:
        raise HTTPException(status_code=503, detail="通知模块尚未就绪")
    return state.notifier


@router.get("", summary="获取通知配置")
async def get_config() -> dict[str, Any]:
    notifier = _notifier()
    config = notifier.config.to_dict()
    return {
        "config": config,
        "stats": notifier.stats,
        "channel_types": [{"value": k, "label": v} for k, v in CHANNEL_LABELS.items()],
    }


@router.put("", summary="保存通知配置")
async def update_config(payload: NotifyConfigUpdate, operator: str = Depends(require_admin)) -> dict[str, Any]:
    notifier = _notifier()
    current = notifier.config
    changes = payload.model_dump(exclude_none=True)

    config = notify_engine.NotifyConfig(
        enabled=changes.get("enabled", current.enabled),
        min_risk_level=changes.get("min_risk_level", current.min_risk_level),
        min_risk_score=changes.get("min_risk_score", current.min_risk_score),
        silence_seconds=changes.get("silence_seconds", current.silence_seconds),
        channels=current.channels,
    )
    if "channels" in changes:
        config.channels = _merge_channels(current.channels, changes["channels"])

    # 先校验地址再落库：避免保存成功但每次发送都失败
    await _check_urls(config.channels)

    notifier.update_config(config)
    if state.system is not None:
        notify_engine.save_config(state.system, config)
    return {"message": f"通知配置已保存（{len(config.channels)} 个渠道）", "config": config.to_dict()}


def _merge_channels(old: list[dict[str, Any]], new: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_name = {str(item.get("name")): item for item in old}
    merged: list[dict[str, Any]] = []
    for item in new:
        channel = dict(item)
        previous = by_name.get(str(channel.get("name")))
        password = channel.get("smtp_password")
        if previous and isinstance(password, str) and "*" in password:
            channel["smtp_password"] = previous.get("smtp_password")
        merged.append(channel)
    return merged


@router.post("/test", summary="测试通知渠道")
async def test_channel(payload: NotifyChannel) -> dict[str, Any]:
    """测试指定渠道发送；打码密码回填为库里的真实密码，与保存接口语义一致。"""
    data = payload.model_dump()
    # 打码密码回填为库里该渠道的真实密码（按名称匹配，与保存逻辑一致）
    password = data.get("smtp_password")
    if isinstance(password, str) and "*" in password:
        data["smtp_password"] = _stored_password(str(data.get("name") or ""))
    await _check_urls([data])
    ok, message = await _notifier().test_channel(data)
    return {"ok": ok, "message": message}


def _stored_password(name: str) -> str | None:
    """取出库里同名渠道的明文密码（找不到返回 None）；库里仅有一个渠道时复用其密码。"""
    if state.notifier is None:
        return None
    channels = state.notifier.config.channels or []
    for channel in channels:
        if str(channel.get("name") or "") == name:
            return channel.get("smtp_password")
    if len(channels) == 1:
        return channels[0].get("smtp_password")
    return None