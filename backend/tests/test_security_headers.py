"""app/system/security_headers.py：安全响应头中间件。"""
from __future__ import annotations

import asyncio

from app.system.security_headers import BASE_HEADERS, SecurityHeadersMiddleware


def _run(app, scope=None):
    """用一个最小 ASGI app 跑一遍中间件，返回收集到的响应消息。"""
    messages: list[dict] = []

    async def fake_app(scope, receive, send):
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": b"{}"})

    async def receive():
        return {"type": "http.request", "body": b""}

    async def send(message):
        messages.append(message)

    middleware = SecurityHeadersMiddleware(fake_app)
    asyncio.run(middleware(scope or {"type": "http"}, receive, send))
    return messages


def test_security_headers_added():
    """每个响应都带上安全头。"""
    messages = _run(None)
    headers = dict(messages[0]["headers"])
    assert headers[b"x-content-type-options"] == b"nosniff"
    assert headers[b"x-frame-options"] == b"SAMEORIGIN"
    assert headers[b"referrer-policy"] == b"strict-origin-when-cross-origin"
    assert b"frame-ancestors 'self'" in headers[b"content-security-policy"]


def test_existing_headers_preserved():
    """原有响应头不被覆盖，只做追加。"""
    messages = _run(None)
    headers = dict(messages[0]["headers"])
    assert headers[b"content-type"] == b"application/json"


def test_body_passthrough():
    """响应体透传不受影响。"""
    messages = _run(None)
    assert messages[1]["type"] == "http.response.body"
    assert messages[1]["body"] == b"{}"


def test_non_http_scope_untouched():
    """websocket 等非 http 作用域直接透传，不加头。"""
    messages = _run(None, scope={"type": "websocket"})
    # 假 app 依然会发出消息，但因为 scope 不是 http，中间件不做包装
    assert dict(messages[0]["headers"]).get(b"x-frame-options") is None


def test_no_hsts_by_design():
    """刻意不设置 HSTS：内网 HTTP 部署会被强制跳转 HTTPS 挡在门外。"""
    assert "Strict-Transport-Security" not in BASE_HEADERS


def test_csp_only_frame_ancestors():
    """CSP 只限制 frame-ancestors，不收紧 script/style（否则 antd/echarts 会崩）。"""
    csp = BASE_HEADERS["Content-Security-Policy"]
    assert "frame-ancestors" in csp
    assert "script-src" not in csp
    assert "style-src" not in csp