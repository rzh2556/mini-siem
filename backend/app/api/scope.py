"""数据可见范围（按主机归属限定）。

规则很简单：
- 管理员（admin）与静态 API_TOKEN：不受限，可访问全部主机数据；
- 其他账号（operator / viewer）：只能看到分配给自己的主机（``user_hosts`` 表），
  未分配任何主机时相当于「无可见数据」（返回空结果，而不是全量）。

范围以「主机名集合」表达。所有读接口把用户传进来的 host 条件与范围取交集：
- 若指定了不在范围内的 host，直接得到空结果；
- 若未指定，则只能看到范围内的主机。
"""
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
    """把「用户指定的 host」与「可见范围」求交集。

    返回 None 表示不限（管理员且未指定 host）；返回列表表示只能看这些主机，
    空列表表示无任何可见数据。
    """
    hosts = visible_hosts(username)
    if hosts is None:
        # 管理员 / API_TOKEN：未指定 host 即全量
        return None if not host else [host]
    if host:
        return [host] if host in hosts else []
    return hosts


def host_filter(username: str, host: str | None = None) -> dict[str, Any] | None:
    """构造用于存储查询的 host 过滤片段；None 表示不加限制。"""
    hosts = resolve_hosts(username, host)
    if hosts is None:
        return None
    if not hosts:
        # 无可见数据：用一个必然匹配不到的条件，而不是放行全量
        return {"terms": {"host": ["__no_visible_host__"]}}
    return {"terms": {"host": hosts}}


def can_access_host(username: str, host: str | None) -> bool:
    """判断账号是否能访问某台主机（管理员恒为 True）。"""
    hosts = visible_hosts(username)
    if hosts is None:
        return True
    if not host:
        return False
    return host in hosts


def require_host_access(username: str, host: str | None) -> None:
    """访问越权主机时抛 403（用于详情类接口）。"""
    if not can_access_host(username, host):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="无权访问该主机的数据",
        )
