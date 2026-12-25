"""工单协同处置接口：告警转工单、流转、处置记录、SLA 统计。"""
from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.utils import parse_page, require_admin, require_api_token, require_operator
from app.api.scope import visible_hosts, can_access_host
from app.models.schemas import (
    TicketComment,
    TicketCreate,
    TicketList,
    TicketStats,
    TicketUpdate,
)
from app.state import state
from app.tickets.store import TicketError

router = APIRouter(prefix="/tickets", tags=["工单"], dependencies=[Depends(require_api_token)])


def _store():
    """取工单库；服务未就绪时返回 503。"""
    if state.tickets is None:
        raise HTTPException(status_code=503, detail="工单库尚未就绪，请稍后重试")
    return state.tickets


def _conflict(exc: TicketError) -> HTTPException:
    """把业务异常转成 409（状态流转非法、重复开单等）。"""
    return HTTPException(status_code=409, detail=str(exc))


@router.get("/stats", response_model=TicketStats, summary="工单统计")
async def ticket_stats(operator: str = Depends(require_api_token)) -> dict[str, Any]:
    """各状态数量、超期数量与处理人分布（按账号可见主机统计）。"""
    return await asyncio.to_thread(_store().stats, visible_hosts(operator))


@router.get("", response_model=TicketList, summary="工单列表")
async def list_tickets(
    page: int = Query(default=1, ge=1),
    size: int = Query(default=20, ge=1, le=200),
    status_: str | None = Query(default=None, alias="status"),
    assignee: str | None = None,
    priority: str | None = None,
    keyword: str | None = Query(default=None, description="标题 / 描述 / 主机名"),
    overdue_only: bool = Query(default=False, description="只看已超期未关闭的工单"),
    operator: str = Depends(require_api_token),
) -> dict[str, Any]:
    """按状态 / 处理人 / 优先级 / 关键词筛选并分页。"""
    total, items = await asyncio.to_thread(
        _store().list,
        page=page,
        size=parse_page(size),
        status=status_,
        assignee=assignee,
        priority=priority,
        keyword=keyword,
        overdue_only=overdue_only,
        hostnames=visible_hosts(operator),
    )
    return {"total": total, "items": items}


@router.get("/by-alert/{alert_id}", summary="按告警查工单")
async def ticket_by_alert(alert_id: str, operator: str = Depends(require_api_token)) -> dict[str, Any]:
    """返回该告警关联的未关闭工单（没有则为 null）；非管理员只能查自己负责主机的告警。"""
    ticket = await asyncio.to_thread(_store().find_by_alert, alert_id)
    if ticket is not None and not can_access_host(operator, ticket.get("host")):
        raise HTTPException(status_code=403, detail="无权访问该告警的工单")
    if ticket is None and state.storage is not None:
        # 没有工单时也校验告警是否存在及其主机归属，避免通过 404/空结果探测别的主机告警
        try:
            alert = await state.storage.get_doc(state.storage.alert_index, alert_id)
        except Exception:  # noqa: BLE001
            alert = None
        if alert is not None and not can_access_host(operator, alert.get("host")):
            raise HTTPException(status_code=403, detail="无权访问该告警的工单")
    return {"ticket": ticket}


@router.post("", status_code=201, summary="创建工单")
async def create_ticket(payload: TicketCreate, operator: str = Depends(require_operator)) -> dict[str, Any]:
    """新建工单；可从告警详情页带出告警上下文。"""
    store = _store()
    data = payload.model_dump()
    # 传入 alert_id 时自动补齐告警上的上下文，前端不必重复传
    if data.get("alert_id") and state.storage is not None:
        try:
            alert = await state.storage.get_doc(state.storage.alert_index, data["alert_id"])
        except Exception:  # noqa: BLE001 - 告警查询失败不影响手工开单
            alert = None
        if alert:
            data.setdefault("host", alert.get("host"))
            data.setdefault("src_ip", alert.get("src_ip"))
            data.setdefault("severity", alert.get("severity"))
            data["risk_score"] = data.get("risk_score") or alert.get("risk_score") or 0.0
            data["title"] = data.get("title") or f"{alert.get('rule_name')} · {alert.get('host') or ''}"
    is_admin = True
    if operator != "__api_token__" and state.system is not None:
        is_admin = state.system.role_of(operator) == "admin"
        # 非管理员只能在可见主机范围内创建工单
        if not is_admin:
            if not can_access_host(operator, data.get("host")):
                raise HTTPException(status_code=403, detail="无权为该主机的告警创建工单")

    # 分配人规则：
    # - 未指定分配人时，默认分配给该工单主机（host）对应的负责人账号；
    #   该主机没有负责人时，非管理员创建的工单默认分配给创建人自己，管理员创建则留空；
    # - 管理员创建时可以显式指定分配人（前端用用户下拉框选择，服务端校验账号存在）；
    # - 非管理员创建时不能指定他人，固定为默认负责人（只能处理自己负责的主机）。
    requested_assignee = str(data.get("assignee") or "").strip()
    assignee = ""
    if state.system is not None:
        owner = ""
        host = str(data.get("host") or "").strip()
        if host:
            try:
                owner = str(state.system.host_owners().get(host) or "").strip()
            except Exception:  # noqa: BLE001 - 查询失败按无负责人处理
                owner = ""
        if requested_assignee and is_admin:
            assignee = requested_assignee
        elif owner:
            assignee = owner
        elif not is_admin and operator != "__api_token__":
            assignee = operator
        if requested_assignee and is_admin and state.system.get_user(requested_assignee) is None:
            raise HTTPException(status_code=400, detail=f"指定的分配人账号不存在：{requested_assignee}")
    else:
        assignee = requested_assignee
    try:
        ticket = await asyncio.to_thread(
            store.create,
            title=data.get("title") or "安全事件处置",
            description=data.get("description"),
            alert_id=data.get("alert_id"),
            host=data.get("host"),
            src_ip=data.get("src_ip"),
            severity=data.get("severity"),
            risk_score=float(data.get("risk_score") or 0),
            priority=data.get("priority"),
            assignee=assignee or None,
            creator=operator,
        )
    except TicketError as exc:
        raise _conflict(exc) from exc
    return ticket


@router.get("/{ticket_id}", summary="工单详情")
async def get_ticket(
    ticket_id: int, operator: str = Depends(require_api_token)
) -> dict[str, Any]:
    """返回工单及其全部处置记录。"""
    ticket = await asyncio.to_thread(_store().get, ticket_id)
    if not ticket:
        raise HTTPException(status_code=404, detail="工单不存在")
    if operator != "__api_token__" and state.system is not None:
        if state.system.role_of(operator) != "admin":
            if not can_access_host(operator, ticket.get("host")):
                raise HTTPException(status_code=403, detail="无权访问该工单")
    return ticket


@router.patch("/{ticket_id}", summary="更新工单")
async def update_ticket(
    ticket_id: int, payload: TicketUpdate, operator: str = Depends(require_operator)
) -> dict[str, Any]:
    """状态流转 / 指派 / 调整优先级 / 填写处置结论。"""
    store = _store()
    existing = await asyncio.to_thread(store.get, ticket_id)
    if existing and operator != "__api_token__" and state.system is not None:
        if state.system.role_of(operator) != "admin":
            if not can_access_host(operator, existing.get("host")):
                raise HTTPException(status_code=403, detail="无权修改该工单")
    try:
        ticket = await asyncio.to_thread(
            store.update,
            ticket_id,
            status=payload.status,
            assignee=payload.assignee,
            priority=payload.priority,
            resolution=payload.resolution,
            comment=payload.comment,
            operator=operator,
        )
    except TicketError as exc:
        if "不存在" in str(exc):
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        raise _conflict(exc) from exc
    # 工单关闭时联动关闭对应告警，形成「告警 → 工单 → 闭环」的状态一致
    if payload.status == "closed" and ticket.get("alert_id") and state.storage is not None:
        try:
            await state.storage.update_alert(
                ticket["alert_id"], {"status": "closed", "ack_comment": f"由工单 #{ticket_id} 关闭"}
            )
        except Exception as exc:  # noqa: BLE001 - 联动失败不影响工单本身
            raise HTTPException(status_code=500, detail=f"工单已关闭，但联动告警失败：{exc}") from exc
    return ticket


@router.post("/{ticket_id}/comments", summary="追加处置记录")
async def add_comment(
    ticket_id: int, payload: TicketComment, operator: str = Depends(require_operator)
) -> dict[str, Any]:
    """在工单上追加一条处置记录。"""
    existing = await asyncio.to_thread(_store().get, ticket_id)
    if existing and operator != "__api_token__" and state.system is not None:
        if state.system.role_of(operator) != "admin":
            if not can_access_host(operator, existing.get("host")):
                raise HTTPException(status_code=403, detail="无权评论该工单")
    try:
        return await asyncio.to_thread(_store().add_comment, ticket_id, payload.content, operator)
    except TicketError as exc:
        if "不存在" in str(exc):
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/{ticket_id}", summary="删除工单")
async def delete_ticket(ticket_id: int, _: str = Depends(require_admin)) -> dict[str, Any]:
    """删除工单及其处置记录。"""
    if not await asyncio.to_thread(_store().delete, ticket_id):
        raise HTTPException(status_code=404, detail="工单不存在")
    return {"deleted": True}