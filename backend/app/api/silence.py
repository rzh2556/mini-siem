"""告警静默规则接口：被静默的告警照常入库，但不进默认列表、不触发通知与响应，可随时解除。"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.api.utils import require_admin, require_api_token, require_operator
from app.api.scope import require_host_access, visible_hosts
from app.engine.silence import SilenceError, SilenceStore
from app.state import state
from app.utils.side_channel import side_channel

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/silence", tags=["告警静默"], dependencies=[Depends(require_api_token)])


class SilenceCreate(BaseModel):

    rule_id: str = Field(min_length=1, max_length=128, description="规则 ID，* 表示任意规则")
    src_ip: str | None = Field(default=None, max_length=64)
    host: str | None = Field(default=None, max_length=255)
    user: str | None = Field(default=None, max_length=128)
    reason: str = Field(default="", max_length=500)
    # 支持「7d」「24h」这类相对时间，也支持 ISO 时间；留空表示长期有效
    duration: str | None = Field(default=None, max_length=32)


class SilenceFromAlert(BaseModel):

    alert_id: str = Field(min_length=1, max_length=128)
    # 可选：额外限定账号，避免把同 IP 的其它账号登录也一起静默
    user: str | None = Field(default=None, max_length=128)
    reason: str = Field(default="", max_length=500)
    duration: str | None = Field(default=None, max_length=32)


def _store() -> SilenceStore:
    if state.silence is None:
        raise HTTPException(status_code=503, detail="静默规则模块尚未就绪")
    return state.silence


def _parse_duration(value: str | None) -> datetime | None:
    """把「7d / 24h / 30m / 3600s」解析成绝对过期时间；无法解析返回 None。"""
    if not value:
        return None
    text = value.strip().lower()
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    try:
        if text[-1] in units:
            seconds = int(float(text[:-1]) * units[text[-1]])
        else:
            seconds = int(float(text))
    except (ValueError, IndexError):
        raise HTTPException(status_code=400, detail=f"时长格式无法识别：{value}（示例：30m、12h、7d）")
    if seconds <= 0:
        raise HTTPException(status_code=400, detail="时长必须大于 0")
    return datetime.now(timezone.utc) + timedelta(seconds=seconds)


def _visible(item: dict[str, Any], hosts: list[str] | None) -> bool:
    if hosts is None:
        return True
    host = item.get("host")
    return host is None or host in hosts


def _can_modify(item: dict[str, Any], hosts: list[str] | None) -> bool:
    if hosts is None:
        return True
    host = item.get("host")
    return host is not None and host in hosts


@router.get("/stats", summary="静默规则统计")
async def silence_stats(operator: str = Depends(require_api_token)) -> dict[str, Any]:
    """规则总数、生效中数量与累计命中次数（按账号可见范围统计）。"""
    hosts = visible_hosts(operator)
    if hosts is None:
        return _store().stats()
    items = [item for item in _store().list(include_expired=True) if _visible(item, hosts)]
    now = datetime.now(timezone.utc)
    active = [item for item in items if not _expired(item, now)]
    return {
        "total": len(items),
        "active": len(active),
        "expired": len(items) - len(active),
        "hits": sum(int(item.get("hit_count") or 0) for item in items),
    }


def _expired(item: dict[str, Any], now: datetime) -> bool:
    value = item.get("expires_at")
    if not value:
        return False
    try:
        moment = datetime.fromisoformat(str(value))
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment <= now
    except ValueError:
        return False


@router.get("", summary="静默规则列表")
async def list_silence(
    include_expired: bool = False, operator: str = Depends(require_api_token)
) -> dict[str, Any]:
    hosts = visible_hosts(operator)
    items = _store().list(include_expired=include_expired)
    if hosts is not None:
        items = [item for item in items if _visible(item, hosts)]
    # 读取时顺便把命中计数落库，避免每条告警都写一次库
    _store().flush()
    return {"total": len(items), "items": items}


@router.post("", status_code=201, summary="新增静默规则")
async def create_silence(payload: SilenceCreate, operator: str = Depends(require_admin)) -> dict[str, Any]:
    """新增一条静默规则，之后命中的同类告警不再提醒。"""
    try:
        return _store().create(
            rule_id=payload.rule_id,
            src_ip=payload.src_ip,
            host=payload.host,
            user=payload.user,
            reason=payload.reason,
            expires_at=_parse_duration(payload.duration),
            created_by=operator,
        )
    except SilenceError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/from-alert", status_code=201, summary="从告警生成静默规则")
async def silence_from_alert(
    payload: SilenceFromAlert, operator: str = Depends(require_operator)
) -> dict[str, Any]:
    if state.storage is None:
        raise HTTPException(status_code=503, detail="存储后端尚未就绪")
    alert = await state.storage.get_doc(state.storage.alert_index, payload.alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="告警不存在")
    host = str(alert.get("host") or "").strip()
    require_host_access(operator, host)
    rule_id = alert.get("rule_id")
    if not rule_id:
        raise HTTPException(status_code=400, detail="该告警缺少规则 ID，无法生成静默规则")
    src_ip = alert.get("src_ip")
    if not src_ip:
        raise HTTPException(
            status_code=400,
            detail="该告警没有来源 IP，无法按来源静默；请改用手动新增并指定主机或账号维度",
        )
    # 非管理员必须带上主机维度，避免把其它主机的同类告警一并静默
    scoped_host = host if visible_hosts(operator) is not None else None
    try:
        record = _store().create(
            rule_id=str(rule_id),
            src_ip=str(src_ip),
            host=scoped_host or None,
            user=payload.user,
            reason=payload.reason or f"由告警 {payload.alert_id[:8]} 一键静默",
            expires_at=_parse_duration(payload.duration),
            created_by=operator,
        )
    except SilenceError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    # 把该告警与同源同规则的其它未关闭告警一并标记，立刻从主列表消失
    await _mark_existing(
        rule_id=str(rule_id), src_ip=str(src_ip), silence_id=record["id"],
        reason=record.get("reason") or "", host=scoped_host or None,
    )
    return record


async def _mark_existing(
    rule_id: str, src_ip: str, silence_id: str, reason: str, host: str | None = None
) -> None:
    if state.storage is None:
        return
    filters: list[dict[str, Any]] = [
        {"term": {"rule_id": rule_id}},
        {"term": {"src_ip": src_ip}},
        {"terms": {"status": ["open", "acknowledged"]}},
    ]
    if host:
        filters.append({"term": {"host": host}})
    with side_channel("补标记历史告警"):
        resp = await state.storage.search(
            index=state.storage.alert_index,
            query={"bool": {"filter": filters}},
            size=500,
        )
        for hit in resp.get("hits", {}).get("hits", []):
            await state.storage.update_alert(
                hit["_id"],
                {"silenced": True, "silence_id": silence_id, "silence_reason": reason},
            )


@router.delete("/{silence_id}", summary="解除静默")
async def delete_silence(silence_id: str, operator: str = Depends(require_operator)) -> dict[str, Any]:
    store = _store()
    record = store.get(silence_id)
    if not record:
        raise HTTPException(status_code=404, detail="静默规则不存在")
    if not _can_modify(record, visible_hosts(operator)):
        raise HTTPException(status_code=403, detail="无权解除其他主机或全局的静默规则")
    store.delete(silence_id)
    logger.info("%s 解除静默规则 %s", operator, silence_id)
    return {"deleted": True}


@router.post("/{silence_id}/release", summary="解除静默并恢复历史告警")
async def release_silence(
    silence_id: str, operator: str = Depends(require_operator)
) -> dict[str, Any]:
    store = _store()
    record = store.get(silence_id)
    if not record:
        raise HTTPException(status_code=404, detail="静默规则不存在")
    if not _can_modify(record, visible_hosts(operator)):
        raise HTTPException(status_code=403, detail="无权解除其他主机或全局的静默规则")
    store.delete(silence_id)

    restored = 0
    if state.storage is not None:
        with side_channel("恢复静默告警"):
            resp = await state.storage.search(
                index=state.storage.alert_index,
                query={"term": {"silence_id": silence_id}},
                size=500,
            )
            for hit in resp.get("hits", {}).get("hits", []):
                await state.storage.update_alert(
                    hit["_id"], {"silenced": False, "silence_id": None, "silence_reason": ""}
                )
                restored += 1
    logger.info("%s 解除静默并对 %s 条历史告警恢复提醒", operator, restored)
    return {"deleted": True, "restored": restored}
