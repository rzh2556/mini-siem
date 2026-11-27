"""出站 URL 安全校验：统一的 SSRF 防护，供所有「由用户配置目标地址」的功能复用。

为什么需要统一：在线 GeoIP 与预警通知 Webhook 都会让管理员填写一个地址、由服务端发起
请求。如果各写各的校验，标准迟早会漂移——GeoIP 拦住了内网，通知却漏了，就等于没防。

拦截规则（与 GeoIP 模块原有实现一致）：

1. scheme 只允许 http/https（``file://``、``gopher://`` 等一律拒绝）；
2. 主机名若解析出多个地址，**只要有任意一个**落在内网/环回/链路本地/保留/组播/未指定，
   就拒绝——只拦「全部是内网」会放过 DNS 轮询返回 1 公网 + 1 内网的绕过手法；
3. IPv4-mapped IPv6（``::ffff:169.254.169.254``）先解映射再判断；
4. 逃生口：``SIEM_GEOIP_ALLOWED_HOSTS`` / ``SIEM_NOTIFY_ALLOWED_HOSTS`` 白名单里的主机名
   直接放行（用于自建内网服务），白名单只能由部署方通过环境变量设置。
"""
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
    """读取白名单环境变量（逗号分隔，大小写不敏感）。"""
    raw = os.environ.get(env_name, "") or ""
    return {item.strip().lower() for item in raw.split(",") if item.strip()}


def is_blocked_address(value: str) -> bool:
    """判断 address 是否禁止访问：内网/环回/链路本地/保留/组播/未指定，解析不出也算。"""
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
    """把主机名解析成 IP 列表；字面量 IP 原样返回，解析失败返回空列表。

    注意：``socket.getaddrinfo`` 是阻塞调用，异步路径请通过 ``asyncio.to_thread`` 调用。
    """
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
    """校验一个由用户配置的出站地址，不安全时抛 ``UrlNotSafeError``。

    参数：
    - ``allow_env``：白名单环境变量名（如 ``SIEM_NOTIFY_ALLOWED_HOSTS``）；
    - ``require_placeholder``：要求地址里必须包含的占位符（GeoIP 需要 ``{ip}``）；
      同时禁止占位符出现在主机名中，否则无法静态校验真正要连的主机；
    - ``label``：错误信息里的称呼，便于用户定位是哪个功能报的错。
    """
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
        # 部署方显式放行的内网服务，跳过后续解析校验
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