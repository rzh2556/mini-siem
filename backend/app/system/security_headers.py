"""安全响应头中间件：补齐 nosniff、X-Frame-Options、CSP frame-ancestors 与 Referrer-Policy；不设 HSTS。"""
from __future__ import annotations

BASE_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    # 只限制「谁能把本站嵌进 iframe」，不影响页面自身的样式与脚本
    "Content-Security-Policy": "frame-ancestors 'self'",
}


class SecurityHeadersMiddleware:

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def wrapped_send(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers") or [])
                existing = {key.lower() for key, _ in headers}
                for name, value in BASE_HEADERS.items():
                    if name.lower().encode("latin-1") not in existing:
                        headers.append((name.lower().encode("latin-1"), value.encode("latin-1")))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, wrapped_send)