"""漏洞生命周期管理接口。"""
from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.utils import parse_page, require_admin, require_api_token
from app.models.schemas import VulnBulkImport, VulnCreate, VulnUpdate
from app.ops.store import OpsError, VULN_STATUSES
from app.state import state

router = APIRouter(prefix="/vulns", tags=["漏洞"], dependencies=[Depends(require_api_token)])


def _store():
    """取运营台账库。"""
    if state.ops is None:
        raise HTTPException(status_code=503, detail="漏洞库尚未就绪")
    return state.ops


@router.get("/statuses", summary="漏洞状态枚举")
async def vuln_statuses() -> dict[str, Any]:
    """返回前端可用的状态列表。"""
    return {"statuses": list(VULN_STATUSES)}


@router.get("/stats", summary="漏洞统计")
async def vuln_stats() -> dict[str, Any]:
    """状态 / 严重性 / 主机分布与逾期未修数量。"""
    return await asyncio.to_thread(_store().vuln_stats)


@router.get("", summary="漏洞列表")
async def list_vulns(
    page: int = Query(default=1, ge=1),
    size: int = Query(default=20, ge=1, le=200),
    status_: str | None = Query(default=None, alias="status"),
    severity: str | None = None,
    hostname: str | None = None,
    keyword: str | None = None,
) -> dict[str, Any]:
    """分页查询漏洞（按严重性排序）。"""
    total, items = await asyncio.to_thread(
        _store().list_vulns,
        page=page,
        size=parse_page(size),
        status=status_,
        severity=severity,
        hostname=hostname,
        keyword=keyword,
    )
    return {"total": total, "items": items}


@router.post("", status_code=201, summary="新增漏洞")
async def create_vuln(payload: VulnCreate, operator: str = Depends(require_admin)) -> dict[str, Any]:
    """新增一条漏洞记录。"""
    try:
        return await asyncio.to_thread(_store().add_vuln, payload.model_dump(), operator)
    except OpsError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/bulk", summary="批量导入漏洞")
async def bulk_import_vulns(
    payload: VulnBulkImport, operator: str = Depends(require_admin)
) -> dict[str, Any]:
    """批量导入漏洞（支持扫描器导出格式）。"""
    result = await asyncio.to_thread(
        _store().bulk_add_vulns,
        [item.model_dump() for item in payload.items],
        payload.source or operator,
    )
    return {**result, "total": len(payload.items)}


@router.patch("/{vuln_id}", summary="更新漏洞")
async def update_vuln(
    vuln_id: int, payload: VulnUpdate, _: str = Depends(require_admin)
) -> dict[str, Any]:
    """状态流转（发现→评估→修复中→已修复→已复核）或更新处置信息。"""
    try:
        return await asyncio.to_thread(
            _store().update_vuln, vuln_id, payload.model_dump(exclude_none=True)
        )
    except OpsError as exc:
        if "不存在" in str(exc):
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.delete("/{vuln_id}", summary="删除漏洞")
async def delete_vuln(vuln_id: int, _: str = Depends(require_admin)) -> dict[str, Any]:
    """删除一条漏洞记录。"""
    if not await asyncio.to_thread(_store().delete_vuln, vuln_id):
        raise HTTPException(status_code=404, detail="漏洞不存在")
    return {"deleted": True}