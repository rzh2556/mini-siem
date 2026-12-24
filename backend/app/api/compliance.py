"""配置合规检查接口：基线列表、执行检查、结果与统计。"""
from __future__ import annotations

import asyncio
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from app.api.utils import require_admin, require_api_token
from app.api.scope import visible_hosts
from app.models.schemas import ComplianceRun
from app.ops.compliance import BASELINES, baseline_by_key, collect_features, run_baselines
from app.state import state

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/compliance", tags=["合规"], dependencies=[Depends(require_api_token)])


def _store():
    """取运营台账库。"""
    if state.ops is None:
        raise HTTPException(status_code=503, detail="合规模块尚未就绪")
    return state.ops


@router.get("/baselines", summary="可用基线列表")
async def list_baselines() -> dict[str, Any]:
    """返回全部内置基线及其检查项。"""
    return {
        "items": [
            {
                "key": baseline.key,
                "name": baseline.name,
                "items": [
                    {
                        "item_id": item.item_id,
                        "title": item.title,
                        "description": item.description,
                    }
                    for item in baseline.items
                ],
            }
            for baseline in BASELINES
        ]
    }


@router.post("/check", summary="执行基线检查")
async def run_check(
    payload: ComplianceRun, operator: str = Depends(require_admin)
) -> dict[str, Any]:
    """基于近期告警推断各主机的配置合规情况。

    检查结果覆盖保存：同一基线每次检查都以最新结果为准，避免历史结果混在一起。
    """
    if payload.baseline and not baseline_by_key(payload.baseline):
        raise HTTPException(status_code=400, detail=f"未知基线：{payload.baseline}")
    if state.storage is None:
        raise HTTPException(status_code=503, detail="存储后端尚未就绪")

    features = await collect_features(state.storage.search, state.storage.alert_index, payload.hours)
    if not features:
        return {
            "checked": 0,
            "hosts": 0,
            "message": "近期没有告警数据，无法推断配置合规情况；请先接入日志或扩大时间范围",
            "results": [],
        }
    results = await run_baselines(features, payload.baseline)
    saved = await asyncio.to_thread(
        _store().save_compliance, results, payload.baseline or "all"
    )
    logger.info("管理员 %s 执行基线检查：%s 条结果（基线 %s）", operator, saved, payload.baseline or "全部")
    return {
        "checked": saved,
        "hosts": len(features),
        "baseline": payload.baseline or "all",
        "results": results,
    }


@router.get("/results", summary="合规检查结果")
async def compliance_results(
    baseline: str | None = None, operator: str = Depends(require_api_token)
) -> dict[str, Any]:
    """返回最近一次检查的明细结果（非管理员只看自己负责主机）。"""
    items = await asyncio.to_thread(_store().list_compliance, baseline, visible_hosts(operator))
    return {"total": len(items), "items": items}


@router.get("/stats", summary="合规统计")
async def compliance_stats(operator: str = Depends(require_api_token)) -> dict[str, Any]:
    """整体通过率与各检查项的通过情况（按账号可见主机统计）。"""
    return await asyncio.to_thread(_store().compliance_stats, visible_hosts(operator))