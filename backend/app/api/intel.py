"""威胁情报接口：IOC 管理、批量导入与统计。"""
from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.utils import parse_page, require_admin, require_api_token
from app.intel.store import IOC_TYPES, THREAT_TYPES, IntelError
from app.models.schemas import IocBulkImport, IocCreate, IocList, IocStats
from app.state import state

router = APIRouter(prefix="/intel", tags=["威胁情报"], dependencies=[Depends(require_api_token)])


def _store():
    """取情报库。"""
    if state.intel is None:
        raise HTTPException(status_code=503, detail="威胁情报库尚未就绪")
    return state.intel


@router.get("/types", summary="可用的 IOC 与威胁类型")
async def intel_types() -> dict[str, Any]:
    """返回前端下拉框需要的枚举。"""
    return {"ioc_types": list(IOC_TYPES), "threat_types": list(THREAT_TYPES)}


@router.get("/stats", response_model=IocStats, summary="情报统计")
async def intel_stats() -> dict[str, Any]:
    """各类型数量、活跃 / 过期数与命中排行。"""
    return await asyncio.to_thread(_store().stats)


@router.get("", response_model=IocList, summary="IOC 列表")
async def list_iocs(
    page: int = Query(default=1, ge=1),
    size: int = Query(default=20, ge=1, le=200),
    ioc_type: str | None = None,
    threat: str | None = None,
    keyword: str | None = None,
    active_only: bool = Query(default=True),
) -> dict[str, Any]:
    """分页查询 IOC。"""
    total, items = await asyncio.to_thread(
        _store().list,
        page=page,
        size=parse_page(size),
        ioc_type=ioc_type,
        threat=threat,
        keyword=keyword,
        active_only=active_only,
    )
    return {"total": total, "items": items}


@router.post("", status_code=201, summary="新增 IOC")
async def create_ioc(payload: IocCreate, operator: str = Depends(require_admin)) -> dict[str, Any]:
    """新增或更新一条 IOC（同类型同值视为同一条）。"""
    try:
        return await asyncio.to_thread(
            _store().add,
            ioc_type=payload.ioc_type,
            value=payload.value,
            threat=payload.threat,
            severity=payload.severity,
            note=payload.note,
            ttl_days=payload.ttl_days,
            operator=operator,
        )
    except IntelError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/bulk", summary="批量导入 IOC")
async def bulk_import(payload: IocBulkImport, operator: str = Depends(require_admin)) -> dict[str, Any]:
    """批量导入 IOC；返回导入 / 更新 / 跳过条数。"""
    items = [item.model_dump() for item in payload.items]
    result = await asyncio.to_thread(_store().bulk_import, items, payload.source or operator)
    return {**result, "total": len(items)}


@router.delete("/{ioc_id}", summary="删除 IOC")
async def delete_ioc(ioc_id: int, _: str = Depends(require_admin)) -> dict[str, Any]:
    """删除一条 IOC 并刷新内存索引。"""
    if not await asyncio.to_thread(_store().delete, ioc_id):
        raise HTTPException(status_code=404, detail="IOC 不存在")
    return {"deleted": True}