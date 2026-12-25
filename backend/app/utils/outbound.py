"""出站 URL 安全校验（SSRF 防护）：仅允许 http/https，解析地址中任一为内网即拒绝；白名单只能由部署方通过环境变量设置。"""
from __future__ import annotations

import ipaddress
import os
import socket
from urllib.parse import urlsplit

from app.utils.net import is_internal_ip

# 只允许 http/https：其它协议会显著扩大 SSRF 面
ALLOWED_SCHEMES = frozenset({"http", "https"})


class UrlNotSafeError(RuntimeError):
    """出站地址不安全（由调用方转成 4xx 或降级处理）。"""


def allowed_hosts(env_name: str) -> set[str]:
    raw = os.environ.get(env_name, "") or ""
    return {item.strip().lower() for item in raw.split(",") if item.strip()}


def is_blocked_address(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return True
    mapped = getattr(ip, "ipv4_mapped", None)  # ::ffff:169.254.169.254 之类的映射地址
    if mapped is not None:
        ip = mapped
    if is_internal_ip(str(ip)):
        return True
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def resolve_host_addresses(host: str) -> list[str]:
    """把主机名解析成 IP 列表；字面量 IP 原样返回，解析失败返回空列表（阻塞调用，异步路径用 asyncio.to_thread）。"""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return [host]
    try:
        infos = socket.getaddrinfo(host, None)
    except (OSError, UnicodeError):
        return []
    addresses: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        address = str(sockaddr[0]).split("%", 1)[0]  # 去掉 IPv6 的 scope id
        if address and address not in addresses:
            addresses.append(address)
    return addresses


def validate_outbound_url(
    url: str,
    *,
    allow_env: str,
    require_placeholder: str | None = None,
    label: str = "地址",
) -> None:
    candidate = (url or "").strip()
    if not candidate:
        raise UrlNotSafeError(f"{label}为空")

    if require_placeholder and require_placeholder not in candidate:
        raise UrlNotSafeError(f"{label}必须包含 {require_placeholder} 占位符")

    try:
        parts = urlsplit(candidate)
    except ValueError as exc:
        raise UrlNotSafeError(f"{label}无法解析（{exc}）") from exc

    scheme = (parts.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UrlNotSafeError(
            f"{label}只允许 http/https，当前为 {parts.scheme or '（缺失）'}"
        )

    host = (parts.hostname or "").strip()
    if not host:
        raise UrlNotSafeError(f"{label}缺少主机名")
    if require_placeholder and ("{" in host or "}" in host):
        raise UrlNotSafeError(
            f"{label}的主机名不能包含占位符，请把 {require_placeholder} 放到路径或查询参数"
        )
    if host.lower() in allowed_hosts(allow_env):
        return

    addresses = resolve_host_addresses(host)
    if not addresses:
        raise UrlNotSafeError(f"{label}无法校验主机 {host}（DNS 解析失败）")
    blocked = [address for address in addresses if is_blocked_address(address)]
    if blocked:
        # 任一个解析结果是内网即拒绝：只拦「全部内网」会放过 DNS 轮询绕过
        raise UrlNotSafeError(
            f"{label}指向内网/保留地址（{', '.join(blocked[:3])}），已拒绝；"
            f"如确需访问内网服务，请把主机名加入环境变量 {allow_env}"
        )