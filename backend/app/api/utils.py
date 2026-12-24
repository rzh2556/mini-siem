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
    """构造时间范围查询片段。"""
    if not start and not end:
        return None
    bounds: dict[str, str] = {}
    if start:
        bounds["gte"] = start.astimezone(timezone.utc).isoformat()
    if end:
        bounds["lte"] = end.astimezone(timezone.utc).isoformat()
    return {"range": {field: bounds}}


def parse_page(size: int, maximum: int = 200) -> int:
    """限制分页大小，防止单次拉取过多数据。"""
    return max(1, min(size, maximum))


def _bearer_token(authorization: str) -> str:
    """从 Authorization 头中提取 Bearer 令牌。"""
    return authorization.removeprefix("Bearer").strip()


AGENT_TOKEN_PLACEHOLDER = "change-me-agent-token"


async def require_agent_token(x_agent_token: str = Header(default="")) -> None:
    """校验 Agent 上报令牌（与后台登录账号相互独立）。

    先看总开关，再看令牌：
    1. 后台关闭「Agent 自动采集」后，无论令牌是否正确一律 403，
       这样 Agent 侧能明确知道是采集被停用，而不是令牌配错；
    2. 安全默认：令牌未配置或仍是示例占位值时**拒绝**上报，而不是放行，
       避免“忘了配 AGENT_TOKEN”直接变成人人可写日志。
    """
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
    """要求管理员登录且已完成首次改密，返回登录用户名。

    初始密码是启动日志里打印的随机串。前端会弹窗强制修改，但直接调接口就能绕过，
    所以服务端也拦一道：令牌里 ``mc`` 为真时，除改密与 /auth/me 外一律 403。
    """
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
    """要求非只读账号（admin 或 operator）且已完成首次改密，返回登录用户名。

    用于「处置类」写操作：确认/关闭/批量关闭告警、创建或流转工单、AI 研判、封禁/解封等。
    只读观察者（viewer）只能看，不能做这些动作。系统级配置（规则、用户、防火墙策略等）
    仍然只允许管理员（require_admin）。
    """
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
    """前端/API 访问鉴权：接受登录 JWT，或配置的静态 API_TOKEN。"""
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
