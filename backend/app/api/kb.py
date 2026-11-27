"""安全知识库接口：沉淀处置经验，支撑分析与决策。"""
from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.utils import parse_page, require_admin, require_api_token
from app.models.schemas import KbArticleCreate
from app.ops.store import OpsError
from app.state import state

router = APIRouter(prefix="/kb", tags=["知识库"], dependencies=[Depends(require_api_token)])


def _store():
    """取运营台账库。"""
    if state.ops is None:
        raise HTTPException(status_code=503, detail="知识库尚未就绪")
    return state.ops


@router.get("", summary="知识条目列表")
async def list_articles(
    page: int = Query(default=1, ge=1),
    size: int = Query(default=20, ge=1, le=200),
    category: str | None = None,
    keyword: str | None = None,
) -> dict[str, Any]:
    """分页查询知识条目（列表只返回摘要，正文需查详情）。"""
    total, items, categories = await asyncio.to_thread(
        _store().list_articles, page=page, size=parse_page(size), category=category, keyword=keyword
    )
    return {"total": total, "items": items, "categories": categories}


@router.get("/{article_id}", summary="知识条目详情")
async def get_article(article_id: int) -> dict[str, Any]:
    """返回完整正文。"""
    article = await asyncio.to_thread(_store().get_article, article_id)
    if not article:
        raise HTTPException(status_code=404, detail="知识条目不存在")
    return article


@router.post("", status_code=201, summary="新增知识条目")
async def create_article(
    payload: KbArticleCreate, operator: str = Depends(require_admin)
) -> dict[str, Any]:
    """新增一条知识（处置经验、分析方法、规则说明等）。"""
    try:
        return await asyncio.to_thread(_store().add_article, payload.model_dump(), operator)
    except OpsError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.put("/{article_id}", summary="更新知识条目")
async def update_article(
    article_id: int, payload: KbArticleCreate, _: str = Depends(require_admin)
) -> dict[str, Any]:
    """整体更新知识条目。"""
    try:
        return await asyncio.to_thread(_store().update_article, article_id, payload.model_dump())
    except OpsError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.delete("/{article_id}", summary="删除知识条目")
async def delete_article(article_id: int, _: str = Depends(require_admin)) -> dict[str, Any]:
    """删除一条知识。"""
    if not await asyncio.to_thread(_store().delete_article, article_id):
        raise HTTPException(status_code=404, detail="知识条目不存在")
    return {"deleted": True}