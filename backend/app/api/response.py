"""自动化响应编排接口：剧本管理、手动执行、执行记录与统计。"""
from __future__ import annotations

import logging
import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.utils import require_admin, require_api_token, require_operator
from app.api.scope import require_host_access, visible_hosts
from app.engine.response import ACTION_TYPES, TRIGGER_FIELDS, Playbook
from app.models.schemas import PlaybookRunRequest, PlaybookSave
from app.state import state
from app.utils.side_channel import side_channel

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/response", tags=["响应编排"], dependencies=[Depends(require_api_token)])

# 剧本 ID 只允许小写字母数字与中划线，避免异常字符
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")


def _engine():
    """取响应编排引擎。"""
    if state.responder is None:
        raise HTTPException(status_code=503, detail="响应编排引擎尚未就绪")
    return state.responder


@router.get("/meta", summary="动作与触发条件枚举")
async def response_meta() -> dict[str, Any]:
    """返回前端编辑器需要的动作类型与触发条件说明。"""
    return {
        "actions": [{"value": key, "label": label} for key, label in ACTION_TYPES.items()],
        "triggers": [{"value": key, "label": label} for key, label in TRIGGER_FIELDS.items()],
    }


@router.get("/stats", summary="响应编排统计")
async def response_stats(operator: str = Depends(require_api_token)) -> dict[str, Any]:
    """剧本数、执行次数与成功率（非管理员只统计自己负责主机的运行）。"""
    return _engine().stats(visible_hosts(operator))


@router.get("/playbooks", summary="剧本列表")
async def list_playbooks() -> dict[str, Any]:
    """列出全部响应剧本。"""
    items = [item.to_dict() for item in _engine().list()]
    return {"total": len(items), "items": items}


@router.post("/playbooks", status_code=201, summary="新建剧本")
async def create_playbook(
    payload: PlaybookSave, operator: str = Depends(require_admin)
) -> dict[str, Any]:
    """新建一个响应剧本。"""
    if not ID_RE.match(payload.id):
        raise HTTPException(status_code=400, detail="剧本 ID 需为 2~64 位小写字母、数字或中划线")
    engine = _engine()
    if engine.get(payload.id):
        raise HTTPException(status_code=409, detail=f"剧本 ID 已存在：{payload.id}")
    playbook = Playbook(
        id=payload.id,
        name=payload.name,
        description=payload.description or "",
        enabled=payload.enabled,
        trigger=payload.trigger,
        actions=payload.actions,
        stop_on_error=payload.stop_on_error,
        dry_run=payload.dry_run,
        cooldown_seconds=payload.cooldown_seconds,
    )
    engine.upsert(playbook)
    _persist(engine)
    logger.info("管理员 %s 新建响应剧本 %s", operator, playbook.id)
    return playbook.to_dict()


@router.put("/playbooks/{playbook_id}", summary="更新剧本")
async def update_playbook(
    playbook_id: str, payload: PlaybookSave, operator: str = Depends(require_admin)
) -> dict[str, Any]:
    """整体更新一个响应剧本。"""
    engine = _engine()
    current = engine.get(playbook_id)
    if not current:
        raise HTTPException(status_code=404, detail="剧本不存在")
    playbook = Playbook(
        id=playbook_id,
        name=payload.name,
        description=payload.description or "",
        enabled=payload.enabled,
        trigger=payload.trigger,
        actions=payload.actions,
        stop_on_error=payload.stop_on_error,
        dry_run=payload.dry_run,
        cooldown_seconds=payload.cooldown_seconds,
        created_at=current.created_at,
    )
    engine.upsert(playbook)
    _persist(engine)
    logger.info("管理员 %s 更新响应剧本 %s", operator, playbook_id)
    return playbook.to_dict()


@router.delete("/playbooks/{playbook_id}", summary="删除剧本")
async def delete_playbook(playbook_id: str, operator: str = Depends(require_admin)) -> dict[str, Any]:
    """删除一个响应剧本。"""
    engine = _engine()
    if not engine.delete(playbook_id):
        raise HTTPException(status_code=404, detail="剧本不存在")
    _persist(engine)
    logger.info("管理员 %s 删除响应剧本 %s", operator, playbook_id)
    return {"deleted": True}


@router.post("/playbooks/{playbook_id}/run", summary="手动执行剧本")
async def run_playbook(
    playbook_id: str, payload: PlaybookRunRequest, operator: str = Depends(require_operator)
) -> dict[str, Any]:
    """对指定告警手动执行一次剧本（常用于演练与补救）；operator 仅限自己负责主机的告警。"""
    engine = _engine()
    playbook = engine.get(playbook_id)
    if not playbook:
        raise HTTPException(status_code=404, detail="剧本不存在")
    if state.storage is None:
        raise HTTPException(status_code=503, detail="存储后端尚未就绪")

    alert = await state.storage.get_doc(state.storage.alert_index, payload.alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="告警不存在")
    require_host_access(operator, alert.get("host"))
    alert["id"] = payload.alert_id
    record = await engine.execute(playbook, alert, trigger_reason=f"手动执行（{operator}）")
    return record


@router.get("/runs", summary="执行记录")
async def list_runs(
    limit: int = Query(default=50, ge=1, le=200), operator: str = Depends(require_api_token)
) -> dict[str, Any]:
    """最近的剧本执行记录（最新在前）；非管理员只看自己负责主机的执行记录。"""
    items = _engine().recent_runs(limit)
    hosts = visible_hosts(operator)
    if hosts is not None:
        items = [item for item in items if str(item.get("host") or "") in hosts]
    return {"total": len(items), "items": items}


def _persist(engine) -> None:
    """把剧本持久化到系统库（失败只记日志，不影响内存态）。"""
    if state.system is None:
        return
    with side_channel("持久化响应剧本"):
        # 直接存剧本字典列表：set_value 内部会做 JSON 序列化
        state.system.set_value("response_playbooks", [item.to_dict() for item in engine.list()])
