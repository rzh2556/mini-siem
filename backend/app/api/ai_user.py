"""个人 AI 配置接口：每个账号可配置自己的模型 API；密钥只回掩码，优先于管理员 AI。"""
from __future__ import annotations

import logging
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from app.api.utils import require_api_token
from app.engine import ai
from app.models.schemas import AIConfigUpdate
from app.models.schemas import AITestRequest
from app.state import state

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/my/ai", tags=["个人 AI 配置"], dependencies=[Depends(require_api_token)])


def _system():
    if state.system is None:
        raise HTTPException(status_code=503, detail="系统尚未初始化完成，请稍后重试")
    return state.system


def _can_use_admin_ai(username: str) -> bool:
    """该账号是否可以使用管理员配置的全局 AI API。"""
    if username == "__api_token__" or not username:
        return True
    system = _system()
    try:
        user = system.get_user(username) or {}
    except Exception:  # noqa: BLE001
        return False
    role = user.get("role") or "operator"
    return role == "admin" or bool(user.get("admin_ai"))


def _public_payload(username: str) -> dict[str, Any]:
    system = _system()
    personal = ai.get_user_config(system, username)
    return {
        "config": personal.public(),
        "can_use_admin_ai": _can_use_admin_ai(username),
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


@router.get("", summary="获取我的 AI 配置")
async def get_my_ai(operator: str = Depends(require_api_token)) -> dict[str, Any]:
    """返回当前账号的个人 AI 配置（密钥掩码）、服务商预设与是否可使用管理员 AI。"""
    return _public_payload(operator)


@router.put("", summary="保存我的 AI 配置")
async def update_my_ai(
    payload: AIConfigUpdate, operator: str = Depends(require_api_token)
) -> dict[str, Any]:
    username = operator
    system = _system()
    current = ai.get_user_config(system, username)
    changes = payload.model_dump(exclude_unset=True)
    if "api_key" in changes:
        submitted = changes.get("api_key")
        if submitted is None or (isinstance(submitted, str) and "*" in submitted and "*" in (current.api_key or "")):
            changes.pop("api_key", None)
        elif submitted == "":
            changes["api_key"] = ""
    updated = ai.apply_update(current, changes)
    if updated.enabled and not updated.effective_base_url:
        raise HTTPException(status_code=400, detail="启用 AI 分析前必须填写接口地址（base_url）")
    if updated.enabled and not updated.effective_model:
        raise HTTPException(status_code=400, detail="启用 AI 分析前必须填写模型名称")
    ai.save_user_config(system, username, updated)
    logger.info("账号 %s 更新了个人 AI 配置（启用=%s，密钥=%s）", username, updated.enabled, bool(updated.api_key))
    return {"message": "个人 AI 配置已保存", "config": updated.public(), "can_use_admin_ai": _can_use_admin_ai(username)}


@router.delete("", summary="清空我的 AI 配置")
async def reset_my_ai(operator: str = Depends(require_api_token)) -> dict[str, Any]:
    username = operator
    system = _system()
    ai.save_user_config(system, username, ai.AIConfig())
    return {"message": "个人 AI 配置已清空", "config": ai.AIConfig().public(), "can_use_admin_ai": _can_use_admin_ai(username)}


@router.post("/test", summary="测试我的 AI 配置")
async def test_my_ai(
    payload: AITestRequest, operator: str = Depends(require_api_token)
) -> dict[str, Any]:
    username = operator
    system = _system()
    current = ai.get_user_config(system, username)
    changes = payload.model_dump(exclude_unset=True)
    if "api_key" in changes and isinstance(changes["api_key"], str) and "*" in changes["api_key"]:
        changes.pop("api_key")
    merged = ai.apply_update(current, changes)
    if not merged.effective_base_url:
        raise HTTPException(status_code=400, detail="请先填写接口地址（base_url）")
    if not merged.effective_model:
        raise HTTPException(status_code=400, detail="请先填写模型名称")
    if not merged.api_key and merged.provider != "ollama":
        raise HTTPException(status_code=400, detail="请先填写 API Key（本地 Ollama 可留空）")
    started = time.monotonic()
    prompt = "这是一次连通性测试。请只回复四个字：连通性正常。"
    gate = state.ai_gate or ai.AnalysisGate()
    state.ai_gate = gate
    try:
        async with gate:
            text = await ai.complete(merged, prompt, timeout=min(merged.timeout_seconds, 30))
    except ai.AIError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    elapsed = round(time.monotonic() - started, 2)
    return {
        "ok": True,
        "elapsed_seconds": elapsed,
        "model": merged.effective_model,
        "reply": text[:200],
        "message": f"连通正常（{elapsed} 秒）",
    }
