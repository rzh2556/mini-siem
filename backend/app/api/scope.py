"""数据可见范围（按主机归属限定）：管理员与 API_TOKEN 不受限，其他账号只能看到分配给自己的主机（空列表表示无数据）。"""
from __future__ import annotations

from typing import Any

from fastapi import HTTPException, status

from app.state import state

ALL_SCOPE = "__all__"


def visible_hosts(username: str) -> list[str] | None:
    """返回账号可见的主机名列表；返回 None 表示不受限（管理员 / API_TOKEN）。"""
    if username == "__api_token__":
        return None
    if state.system is None:
        return None
    role = state.system.role_of(username)
    if role == "admin":
        return None
    return state.system.user_hosts(username)


def resolve_hosts(username: str, host: str | None = None) -> list[str] | None:
    """把用户指定的 host 与可见范围求交集；None 表示不限，空列表表示无可见数据。"""
    hosts = visible_hosts(username)
    if hosts is None:
        # 管理员 / API_TOKEN：未指定 host 即全量
        return None if not host else [host]
    if host:
        return [host] if host in hosts else []
    return hosts


def host_filter(username: str, host: str | None = None) -> dict[str, Any] | None:
    hosts = resolve_hosts(username, host)
    if hosts is None:
        return None
    if not hosts:
        # 无可见数据：用一个必然匹配不到的条件，而不是放行全量
        return {"terms": {"host": ["__no_visible_host__"]}}
    return {"terms": {"host": hosts}}


def can_access_host(username: str, host: str | None) -> bool:
    hosts = visible_hosts(username)
    if hosts is None:
        return True
    if not host:
        return False
    return host in hosts


def require_host_access(username: str, host: str | None) -> None:
    if not can_access_host(username, host):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="无权访问该主机的数据",
        )
