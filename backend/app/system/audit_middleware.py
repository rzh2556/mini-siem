"""审计中间件：统一记录写操作，业务代码无需关心。

用纯 ASGI 中间件而不是 ``BaseHTTPMiddleware``：后者会包装 request 流，
在下游解析完 body 之后再读 request.body() 可能拿不到内容。
这里在消息级别累积 body 分片，响应结束后一次性落库，对下游零干扰。
"""
from __future__ import annotations

import logging

from app.state import state
from app.system.audit import (
    AUDIT_METHODS,
    action_label,
    detail_for,
    domain_of,
    safe_path,
)

logger = logging.getLogger(__name__)

# Agent 采集接口是高频机机调用（每 5 秒一批），记录会把审计表撑爆且没有追溯价值：
# 采集令牌本身已经独立鉴权，真正需要审计的是「人」在后台做的操作。
_SKIP_PREFIXES = ("/api/v1/ingest",)

# body 累积上限：超过部分丢弃，避免把大文件传进内存
_MAX_BODY_BYTES = 64 * 1024


class AuditMiddleware:
    """ASGI 中间件：记录写请求的操作人、动作、结果与脱敏后的详情。"""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        """包装调用，必要时缓存 request body 并在响应结束后记录。"""
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method = scope.get("method", "").upper()
        path = scope.get("path", "")
        should_audit = (
            method in AUDIT_METHODS
            and state.assets is not None
            and path.startswith("/api/v1/")
            and not path.startswith(_SKIP_PREFIXES)
        )
        if not should_audit:
            await self.app(scope, receive, send)
            return

        chunks: list[bytes] = []
        buffered = 0
        status_code = 500

        async def wrapped_receive():
            """透传消息的同时缓存 request body 分片。"""
            nonlocal buffered
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                if chunk and buffered < _MAX_BODY_BYTES:
                    chunks.append(chunk)
                    buffered += len(chunk)
            return message

        async def wrapped_send(message):
            """记录响应状态码，并在响应开始时落审计。"""
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message.get("status", 500))
            await send(message)

        await self.app(scope, wrapped_receive, wrapped_send)

        try:
            _record(scope, method, path, b"".join(chunks), status_code)
        except Exception as exc:  # noqa: BLE001 - 审计失败绝不影响业务响应
            logger.warning("审计记录写入失败：%s", exc)


def _header(scope, name: str) -> str:
    """从 ASGI scope 中取请求头。"""
    for key, value in scope.get("headers") or []:
        if key.decode("latin-1").lower() == name:
            return value.decode("latin-1")
    return ""


def _record(scope, method: str, path: str, body: bytes, status_code: int) -> None:
    """解析操作人并落库。"""
    store = state.assets
    if store is None:
        return
    store.record_audit(
        username=_username_from(scope),
        action=action_label(method, path, status_code),
        method=method,
        path=safe_path(path),
        status=status_code,
        domain=domain_of(path),
        detail=detail_for(path, body, _header(scope, "content-type")),
        ip=(scope.get("client") or (None, None))[0],
        user_agent=_header(scope, "user-agent"),
    )


def _username_from(scope) -> str | None:
    """从 Bearer 令牌解析操作人；无法解析时记为匿名（如登录失败场景）。"""
    token = _header(scope, "authorization").removeprefix("Bearer").strip()
    if token and state.system is not None:
        try:
            return state.system.verify_token(token) or None
        except Exception:  # noqa: BLE001
            return None
    return None