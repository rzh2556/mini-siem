"""资产管理接口：资产 CRUD、筛选分页、统计、关联告警与趋势、永久忽略列表。

鉴权沿用项目约定：读接口用 ``require_api_token``（登录 JWT 或静态 API_TOKEN），
写接口用 ``require_admin``（登录且已完成首次改密）。
"""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.api.utils import parse_page, require_admin, require_api_token, require_operator
from app.api.scope import resolve_hosts, require_host_access, visible_hosts
from app.config import settings
from app.models.schemas import (
    Asset,
    AssetBulkUpdate,
    AssetCreate,
    AssetList,
    AssetStats,
    AssetUpdate,
    IgnoredHost,
    IgnoredHostCreate,
)
from app.state import state

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/assets", tags=["资产"], dependencies=[Depends(require_api_token)])

# 允许的趋势时间范围（小时）
TREND_HOURS = {1, 6, 12, 24, 72, 168}
# 趋势折线的分桶间隔：按范围自动选择，避免一天的数据画出几百个点
TREND_INTERVALS = ((6, "10m"), (24, "30m"), (72, "1h"), (168, "6h"))


def _store():
    """取资产库；未初始化时返回 503（多数情况下意味着服务正在启动）。"""
    if state.assets is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="资产库尚未就绪，请稍后重试"
        )
    return state.assets


def _discovery():
    """取自动发现调度器（可能为 None，例如测试中单独构造路由）。"""
    return state.asset_discovery


async def _run(func, *args, **kwargs):
    """在线程里执行同步数据库操作，避免阻塞事件循环。"""
    return await asyncio.to_thread(func, *args, **kwargs)


# ---------------- 统计与列表 ----------------


@router.get("/stats", response_model=AssetStats, summary="资产统计")
async def asset_stats(operator: str = Depends(require_api_token)) -> dict[str, Any]:
    """返回资产总数、来源构成、待标注数量与各维度分布（按账号可见主机统计）。"""
    return await _run(_store().stats, visible_hosts(operator))


@router.get("", response_model=AssetList, summary="资产列表")
async def list_assets(
    page: int = Query(default=1, ge=1),
    size: int = Query(default=20, ge=1, le=200),
    keyword: str | None = Query(default=None, description="主机名 / 显示名 / IP / 责任人"),
    importance: int | None = Query(default=None, ge=1, le=5),
    asset_type: str | None = Query(default=None),
    department: str | None = Query(default=None),
    status_: str | None = Query(default=None, alias="status"),
    source: str | None = Query(default=None, description="manual / auto"),
    sort: str = Query(default="last_seen"),
    order: str = Query(default="desc", pattern="^(asc|desc)$"),
    operator: str = Depends(require_api_token),
) -> dict[str, Any]:
    """按重要性 / 类型 / 部门 / 状态 / 来源 / 关键词筛选并分页。"""
    scope_hosts = visible_hosts(operator)
    total, items = await _run(
        _store().list,
        page=page,
        size=parse_page(size),
        keyword=keyword,
        importance=importance,
        asset_type=asset_type,
        department=department,
        status=status_,
        source=source,
        sort=sort,
        order=order,
        hostnames=scope_hosts,
    )
    discovery = _discovery()
    return {
        "total": total,
        "items": items,
        "auto_discovery": discovery.enabled if discovery else settings.asset_auto_discovery,
    }


# ---------------- 忽略列表 ----------------
# 注意：/ignored 相关路由必须声明在 /{asset_id} 之前，否则会被当成 ID 匹配


@router.get("/ignored", response_model=list[IgnoredHost], summary="永久忽略的主机名")
async def list_ignored(operator: str = Depends(require_api_token)) -> list[dict[str, Any]]:
    """列出不再自动发现的主机名（非管理员只看自己负责的主机）。"""
    items = await _run(_store().list_ignored)
    hosts = visible_hosts(operator)
    if hosts is not None:
        items = [item for item in items if str(item.get("hostname") or "") in hosts]
    return items


@router.post("/ignored", response_model=list[IgnoredHost], summary="新增忽略项")
async def add_ignored(
    payload: IgnoredHostCreate, operator: str = Depends(require_admin)
) -> list[dict[str, Any]]:
    """登记一个永久忽略的主机名；若已存在同名资产会一并移除。"""
    store = _store()
    try:
        await _run(store.add_ignored, payload.hostname, payload.note, operator)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return await _run(store.list_ignored)


@router.delete("/ignored/{hostname}", summary="解除忽略")
async def remove_ignored(hostname: str, _: str = Depends(require_admin)) -> dict[str, Any]:
    """解除忽略，该主机名下一次采集时会被重新自动发现。"""
    store = _store()
    removed = await _run(store.remove_ignored, hostname)
    if not removed:
        raise HTTPException(status_code=404, detail=f"忽略列表中没有主机名 {hostname}")
    discovery = _discovery()
    if discovery:
        # 从「已知」集合移除，否则内存缓存里仍认为它存在，本次进程内不会再发现
        discovery.forget_hostname(hostname)
    return {"removed": True, "hostname": hostname}


# ---------------- 单个资产 ----------------


@router.get("/{asset_id}", response_model=Asset, summary="资产详情")
async def get_asset(
    asset_id: str, operator: str = Depends(require_api_token)
) -> dict[str, Any]:
    """按 ID 读取资产。"""
    asset = await _run(_store().get, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="资产不存在")
    require_host_access(operator, asset.get("hostname"))
    return asset


@router.get("/{asset_id}/alerts", summary="该资产的告警列表")
async def asset_alerts(
    asset_id: str,
    hours: int = Query(default=168, ge=1, le=2160),
    page: int = Query(default=1, ge=1),
    size: int = Query(default=20, ge=1, le=200),
    operator: str = Depends(require_api_token),
) -> dict[str, Any]:
    """按主机名反查告警。

    告警存放在日志存储后端（SQLite 或 ES），不属于资产库，
    这里直接复用统一的 ``storage.search`` 抽象，两种后端都能用。
    """
    store = _store()
    asset = await _run(store.get, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="资产不存在")
    require_host_access(operator, asset.get("hostname"))
    if state.storage is None:
        raise HTTPException(status_code=503, detail="存储后端尚未就绪")

    start = datetime.now(timezone.utc) - timedelta(hours=hours)
    query = {
        "bool": {
            "filter": [
                {"term": {"host": asset["hostname"]}},
                {"range": {"last_seen": {"gte": start.isoformat()}}},
            ]
        }
    }
    resp = await state.storage.search(
        index=state.storage.alert_index,
        query=query,
        sort=[{"last_seen": {"order": "desc"}}],
        page=page,
        size=parse_page(size),
    )
    items = [
        {
            "id": hit["_id"],
            "rule_name": hit["_source"].get("rule_name"),
            "severity": hit["_source"].get("severity"),
            "status": hit["_source"].get("status"),
            "count": hit["_source"].get("count", 1),
            "src_ip": hit["_source"].get("src_ip"),
            "last_seen": hit["_source"].get("last_seen"),
        }
        for hit in resp["hits"]["hits"]
    ]
    return {"total": resp["hits"]["total"]["value"], "items": items}


@router.get("/{asset_id}/trend", summary="该资产的日志量趋势")
async def asset_trend(
    asset_id: str,
    hours: int = Query(default=24, ge=1, le=168),
    operator: str = Depends(require_api_token),
) -> dict[str, Any]:
    """返回该资产按时间分桶的日志量与告警量，供详情抽屉画折线。"""
    store = _store()
    asset = await _run(store.get, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="资产不存在")
    require_host_access(operator, asset.get("hostname"))
    if state.storage is None:
        raise HTTPException(status_code=503, detail="存储后端尚未就绪")

    hours = hours if hours in TREND_HOURS else 24
    interval = next((value for limit, value in TREND_INTERVALS if hours <= limit), "1h")
    start = datetime.now(timezone.utc) - timedelta(hours=hours)
    bounds = {"min": start.isoformat(), "max": datetime.now(timezone.utc).isoformat()}

    logs_resp, alerts_resp = await asyncio.gather(
        state.storage.search(
            index=state.storage.log_index_pattern,
            query={
                "bool": {
                    "filter": [
                        {"term": {"host": asset["hostname"]}},
                        {"range": {"@timestamp": {"gte": start.isoformat()}}},
                    ]
                }
            },
            size=0,
            aggs={
                "series": {
                    "date_histogram": {
                        "field": "@timestamp",
                        "fixed_interval": interval,
                        "min_doc_count": 0,
                        "extended_bounds": bounds,
                    }
                }
            },
        ),
        state.storage.search(
            index=state.storage.alert_index,
            query={
                "bool": {
                    "filter": [
                        {"term": {"host": asset["hostname"]}},
                        {"range": {"first_seen": {"gte": start.isoformat()}}},
                    ]
                }
            },
            size=0,
            aggs={
                "series": {
                    "date_histogram": {
                        "field": "first_seen",
                        "fixed_interval": interval,
                        "min_doc_count": 0,
                        "extended_bounds": bounds,
                    }
                }
            },
        ),
    )

    alert_map = {
        bucket["key"]: bucket["doc_count"]
        for bucket in alerts_resp.get("aggregations", {}).get("series", {}).get("buckets", [])
    }
    points = [
        {
            "time": datetime.fromtimestamp(bucket["key"] / 1000, tz=timezone.utc).isoformat(),
            "logs": bucket["doc_count"],
            "alerts": alert_map.get(bucket["key"], 0),
        }
        for bucket in logs_resp.get("aggregations", {}).get("series", {}).get("buckets", [])
    ]
    return {"hours": hours, "interval": interval, "hostname": asset["hostname"], "points": points}


# ---------------- 写操作 ----------------


def _sync_host_owner(hostname: str | None, owner: str | None) -> None:
    """资产责任人若是系统账号用户名，则把该主机绑定到该账号的可见范围。

    由资产 owner 作为单一事实源：换责任人时旧账号的绑定会被移除；
    owner 为普通文本或为空时清除该主机的账号绑定。
    """
    if state.system is None or not hostname:
        return
    try:
        state.system.set_host_owner(hostname, owner)
    except Exception as exc:  # noqa: BLE001 - 绑定失败不应让资产保存失败
        logger.warning("同步资产责任人绑定失败 %s: %s", hostname, exc)


@router.post("", response_model=Asset, status_code=201, summary="新建资产")
async def create_asset(
    payload: AssetCreate, operator: str = Depends(require_admin)
) -> dict[str, Any]:
    """手工新建资产；主机名重复返回 409。"""
    store = _store()
    try:
        asset = await _run(store.create, payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    discovery = _discovery()
    if discovery:
        # 标记为已知，避免下一批日志又触发一次「自动发现」
        discovery.refresh_hostname(asset["hostname"])
    # 仅当显式填写了责任人时才同步归属（空责任人不清除手工分配的主机范围）
    if str(asset.get("owner") or "").strip():
        _sync_host_owner(asset.get("hostname"), asset.get("owner"))
    logger.info("管理员 %s 新建资产 %s", operator, asset["hostname"])
    return asset


@router.put("/{asset_id}", response_model=Asset, summary="更新资产")
async def update_asset(
    asset_id: str, payload: AssetUpdate, operator: str = Depends(require_admin)
) -> dict[str, Any]:
    """增量更新资产属性（只提交需要修改的字段）。"""
    store = _store()
    changes = payload.model_dump(exclude_none=True)
    try:
        asset = await _run(store.update, asset_id, changes)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    if not asset:
        raise HTTPException(status_code=404, detail="资产不存在")
    if "owner" in changes or "hostname" in changes:
        _sync_host_owner(asset.get("hostname"), asset.get("owner"))
    logger.info("管理员 %s 更新资产 %s：%s", operator, asset["hostname"], ", ".join(changes))
    return asset


@router.patch("/bulk", summary="批量标注资产")
async def bulk_update_assets(
    payload: AssetBulkUpdate, operator: str = Depends(require_admin)
) -> dict[str, Any]:
    """给选中的资产统一设置重要性 / 责任人 / 部门 / 类型 / 状态。"""
    changes = payload.model_dump(exclude={"ids"}, exclude_none=True)
    if not changes:
        raise HTTPException(status_code=400, detail="未提供任何要设置的字段")
    updated = await _run(_store().bulk_update, payload.ids, changes)
    if "owner" in changes:
        for asset_id in payload.ids:
            asset = await _run(_store().get, asset_id)
            if asset:
                _sync_host_owner(asset.get("hostname"), asset.get("owner"))
    logger.info("管理员 %s 批量标注 %s 个资产：%s", operator, updated, ", ".join(changes))
    return {"updated": updated}


@router.delete("/{asset_id}", summary="删除资产")
async def delete_asset(
    asset_id: str,
    ignore: bool = Query(default=True, description="是否加入永久忽略列表，避免下次采集重建"),
    operator: str = Depends(require_admin),
) -> dict[str, Any]:
    """删除资产；默认把主机名加入忽略列表。"""
    removed = await _run(_store().delete, asset_id, ignore, operator)
    if not removed:
        raise HTTPException(status_code=404, detail="资产不存在")
    # 无论是否忽略，该主机名都继续留在内存「已知」集合里：
    # 走忽略时本来就不该重建，不忽略时也应等下一次采集自然重建，
    # 而不是在删除后立刻被仍在处理中的旧批次日志补建回来。
    logger.info("管理员 %s 删除资产 %s（ignore=%s）", operator, removed["hostname"], ignore)
    return {"deleted": True, "hostname": removed["hostname"], "ignored": ignore}


@router.post("/bulk-delete", summary="批量删除资产")
async def bulk_delete_assets(
    ids: list[str],
    ignore: bool = Query(default=True),
    operator: str = Depends(require_admin),
) -> dict[str, Any]:
    """批量删除资产，默认全部加入忽略列表。"""
    if not ids:
        raise HTTPException(status_code=400, detail="未选择任何资产")
    removed = await _run(_store().delete_many, ids, ignore, operator)
    logger.info("管理员 %s 批量删除 %s 个资产（ignore=%s）", operator, removed, ignore)
    return {"deleted": removed}