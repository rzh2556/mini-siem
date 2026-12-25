"""API 通用工具：鉴权依赖、时间解析、查询构造。"""
from __future__ import annotations

import hmac
from datetime import datetime, timezone
from typing import Any

from fastapi import Header, HTTPException, status

from app.config import settings
from app.state import state

# parse_time 实现在 app.utils.time，这里保留同名导出：
# 各 api 路由与测试仍使用 `from app.api.utils import parse_time`。
from app.utils.time import parse_time

__all__ = [
    "parse_page",
    "parse_time",
    "time_range_filter",
    "require_agent_token",
    "require_admin",
    "require_operator",
    "require_api_token",
    "require_login",
    "AGENT_TOKEN_PLACEHOLDER",
]


def time_range_filter(field: str, start: datetime | None, end: datetime | None) -> dict[str, Any] | None:
    if not start and not end:
        return None
    bounds: dict[str, str] = {}
    if start:
        bounds["gte"] = start.astimezone(timezone.utc).isoformat()
    if end:
        bounds["lte"] = end.astimezone(timezone.utc).isoformat()
    return {"range": {field: bounds}}


def parse_page(size: int, maximum: int = 200) -> int:
    return max(1, min(size, maximum))


def _bearer_token(authorization: str) -> str:
    return authorization.removeprefix("Bearer").strip()


AGENT_TOKEN_PLACEHOLDER = "change-me-agent-token"


async def require_agent_token(x_agent_token: str = Header(default="")) -> None:
    """校验 Agent 令牌：采集总开关关闭时一律 403；令牌未配置或为示例占位值时拒绝上报（fail-closed）。"""
    if not settings.agent_ingest_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Agent 自动采集已在后台关闭，采集接口暂停接收上报；如需恢复请到「系统设置」开启",
        )
    configured = (settings.agent_token or "").strip()
    if not configured or configured == AGENT_TOKEN_PLACEHOLDER:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="未配置 AGENT_TOKEN，采集接口已拒绝上报；请在后台或 .env 中设置采集令牌",
        )
    if not hmac.compare_digest(x_agent_token or "", configured):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Agent 令牌无效")


# 处于"必须先改密"状态时仍然放行的路径说明：改密接口与 /auth/me 改用 require_login，
# 因此这里不需要按路径放行。


async def require_login(authorization: str = Header(default="")) -> str:
    """只校验登录态，不检查是否仍需改密（供改密接口与 /auth/me 使用）。"""
    token = _bearer_token(authorization)
    if not token or state.system is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="请先登录")
    username = state.system.verify_token(token)
    if not username:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="登录已过期，请重新登录"
        )
    return username


async def require_admin(authorization: str = Header(default="")) -> str:
    token = _bearer_token(authorization)
    if not token or state.system is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="请先登录")
    claims = state.system.decode_token(token) or {}
    username = state.system.verify_token(token)
    if not username:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="登录已过期，请重新登录"
        )
    if claims.get("mc"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="当前账号仍在使用初始密码，请先修改密码后再使用其它功能",
        )
    # 多用户后：仅管理员角色可访问系统管理类接口；处置人员 / 只读观察者一律 403
    role = state.system.role_of(username) or "operator"
    if role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="该操作仅管理员可用",
        )
    return username


async def require_operator(authorization: str = Header(default="")) -> str:
    token = _bearer_token(authorization)
    if not token or state.system is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="请先登录")
    claims = state.system.decode_token(token) or {}
    username = state.system.verify_token(token)
    if not username:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="登录已过期，请重新登录"
        )
    if claims.get("mc"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="当前账号仍在使用初始密码，请先修改密码后再使用其它功能",
        )
    role = state.system.role_of(username) or "operator"
    if role == "viewer":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="只读账号无权执行该操作，请联系管理员",
        )
    return username


async def require_api_token(authorization: str = Header(default="")) -> str:
    token = _bearer_token(authorization)
    if token and state.system is not None:
        username = state.system.verify_token(token)
        if username:
            # 与 require_admin 保持一致：初始密码未改前，读接口同样不放行，
            # 否则只读接口仍可用初始密码访问，强制改密就成了摆设。
            claims = state.system.decode_token(token) or {}
            if claims.get("mc"):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="当前账号仍在使用初始密码，请先修改密码后再使用其它功能",
                )
            return username
    if settings.api_token and token and hmac.compare_digest(token, settings.api_token):
        return "__api_token__"
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="请先登录或提供有效的访问令牌")
