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

# 渠道类型 -> 中文名
CHANNEL_LABELS = {
    "webhook": "通用 Webhook",
    "email": "邮件",
    "dingtalk": "钉钉机器人",
    "wecom": "企业微信机器人",
    "generic": "通用 HTTP",
}


async def _check_urls(channels: list[dict[str, Any]]) -> None:
    """保存前校验推送地址，把 SSRF 问题挡在配置阶段而不是发送阶段。

    只在保存时提示会让人以为「保存成功了就能用」，实际每次发送都失败；
    提前拦截能给出明确原因与解法。
    """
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
    """返回当前通知配置（邮件密码打码）与运行统计。"""
    notifier = _notifier()
    config = notifier.config.to_dict()
    # 只回掩码；前端保存时若未修改密码则原样提交掩码，后端会保留原值
    return {
        "config": config,
        "stats": notifier.stats,
        "channel_types": [{"value": k, "label": v} for k, v in CHANNEL_LABELS.items()],
    }


@router.put("", summary="保存通知配置")
async def update_config(payload: NotifyConfigUpdate, operator: str = Depends(require_admin)) -> dict[str, Any]:
    """保存通知配置并立即生效（无需重启）。"""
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
    """合并渠道配置：前端提交的打码密码视为「未修改」，沿用旧密码。"""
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
    """向指定渠道真实发送一条测试消息（地址同样经过 SSRF 校验）。"""
    data = payload.model_dump()
    await _check_urls([data])
    ok, message = await _notifier().test_channel(data)
    return {"ok": ok, "message": message}