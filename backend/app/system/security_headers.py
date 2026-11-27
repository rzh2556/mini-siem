"""安全响应头中间件：补齐浏览器侧的防护。

项目默认由后端直接托管前端（``FRONTEND_DIST``，免装 nginx），因此这些响应头没有
nginx 帮忙添加，必须由应用自己补上：

- ``X-Content-Type-Options: nosniff`` —— 阻止浏览器把文件按其它类型解析
  （典型风险：上传的日志被当成 HTML 执行）；
- ``X-Frame-Options: SAMEORIGIN`` + CSP ``frame-ancestors`` —— 防点击劫持
  （攻击者用 iframe 套住控制台，诱导管理员点击封禁按钮）；
- ``Referrer-Policy`` —— 避免把带查询串的 URL（可能含过滤条件）泄露给第三方。

**刻意不设置**：
- ``HSTS``：本项目常见部署是内网 HTTP，强制 HSTS 会把用户挡在门外，应由前置 nginx 按需添加；
- 严格的 ``Content-Security-Policy``：前端用 antd 与 echarts，内联样式较多，
  贸然收紧会让界面直接崩，只加 ``frame-ancestors`` 这一条。
"""
from __future__ import annotations

# 所有响应都带的头
BASE_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    # 只限制「谁能把本站嵌进 iframe」，不影响页面自身的样式与脚本
    "Content-Security-Policy": "frame-ancestors 'self'",
}


class SecurityHeadersMiddleware:
    """给每个响应追加安全头（不覆盖业务代码已显式设置的同名头）。"""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        """包装 send，在响应开始时插入安全头。"""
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