"""用户下拉选项接口：供工单「分配人」下拉框选择系统账号。

- 管理员：可选全部启用的账号（可指定任意用户为分配人）；
- 非管理员：只能看到自己 + 与自己负责的主机有交集的账号（避免把全部用户名暴露给普通用户）。
只返回用户名、显示名、角色，不返回邮箱等敏感信息。
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends

from app.api.scope import visible_hosts
from app.api.utils import require_api_token
from app.state import state

router = APIRouter(prefix="/user-options", tags=["用户"])


def _label(row: dict[str, Any]) -> str:
    name = str(row.get("display_name") or "").strip()
    username = str(row.get("username") or "")
    return f"{name}（{username}）" if name and name != username else username


@router.get("", summary="可选的用户列表（工单分配人下拉）")
async def user_options(operator: str = Depends(require_api_token)) -> dict[str, Any]:
    """返回可选分配人；管理员为全部启用账号，其他账号为与其负责主机相关的账号 + 自己。"""
    if state.system is None:
        return {"total": 0, "items": []}
    rows = state.system.list_users()
    hosts = visible_hosts(operator)
    if hosts is None:
        allowed = [row for row in rows if row.get("enabled") is None or bool(row.get("enabled", 1))]
    else:
        host_set = set(hosts)
        related: set[str] = {operator}
        try:
            # host_owners：hostname -> 负责账号；反查与自己负责主机有交集的账号
            related.update(
                name for host, name in state.system.host_owners().items() if host in host_set
            )
        except Exception:  # noqa: BLE001
            pass
        allowed = [
            row
            for row in rows
            if str(row.get("username") or "") in related and (row.get("enabled") is None or bool(row.get("enabled", 1)))
        ]
    items = [
        {
            "username": row.get("username"),
            "display_name": row.get("display_name"),
            "role": row.get("role") or "operator",
            "label": _label(row),
        }
        for row in sorted(allowed, key=lambda r: str(r.get("username") or ""))
    ]
    return {"total": len(items), "items": items}
