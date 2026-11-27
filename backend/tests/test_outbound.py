"""app/utils/outbound.py：出站地址的 SSRF 防护。"""
from __future__ import annotations

import pytest

from app.utils import outbound
from app.utils.outbound import UrlNotSafeError, is_blocked_address, validate_outbound_url

ENV = "SIEM_TEST_ALLOWED_HOSTS"


@pytest.fixture(autouse=True)
def clear_env(monkeypatch):
    """每个用例都从「没有白名单」开始。"""
    monkeypatch.delenv(ENV, raising=False)


# ---------------- 地址判定 ----------------


def test_blocked_addresses():
    """内网 / 环回 / 链路本地 / 保留 / 元数据地址全部判定为禁止。"""
    for address in (
        "127.0.0.1",
        "10.1.2.3",
        "192.168.1.1",
        "172.16.0.1",
        "169.254.169.254",  # 云元数据
        "0.0.0.0",
        "::1",
        "fe80::1",          # 链路本地
        "ff02::1",          # 组播
    ):
        assert is_blocked_address(address) is True, address


def test_public_addresses_allowed():
    for address in ("8.8.8.8", "1.1.1.1", "2606:4700::1111"):
        assert is_blocked_address(address) is False, address


def test_ipv4_mapped_ipv6_is_unwrapped():
    """::ffff:169.254.169.254 是元数据地址的 IPv6 写法，必须同样拦截。"""
    assert is_blocked_address("::ffff:169.254.169.254") is True
    assert is_blocked_address("::ffff:127.0.0.1") is True


def test_invalid_address_blocked():
    assert is_blocked_address("not-an-ip") is True


# ---------------- URL 校验 ----------------


def test_reject_empty_url():
    with pytest.raises(UrlNotSafeError, match="为空"):
        validate_outbound_url("", allow_env=ENV)


def test_reject_non_http_schemes():
    """file:// / gopher:// 等协议一律拒绝。"""
    for url in ("file:///etc/passwd", "gopher://127.0.0.1:6379/_", "ftp://example.com/x"):
        with pytest.raises(UrlNotSafeError, match="只允许 http/https"):
            validate_outbound_url(url, allow_env=ENV)


def test_reject_missing_host():
    with pytest.raises(UrlNotSafeError, match="缺少主机名"):
        validate_outbound_url("http:///path", allow_env=ENV)


def test_reject_internal_ip_literal():
    """直接写内网 IP 立即拒绝。"""
    for url in (
        "http://127.0.0.1:8080/hook",
        "http://10.0.0.5/hook",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:8080/hook",
    ):
        with pytest.raises(UrlNotSafeError, match="内网/保留地址"):
            validate_outbound_url(url, allow_env=ENV)


def test_reject_domain_resolving_to_internal(monkeypatch):
    """域名解析到内网同样拒绝（防 DNS 指向内网）。"""
    monkeypatch.setattr(outbound, "resolve_host_addresses", lambda host: ["192.168.1.10"])
    with pytest.raises(UrlNotSafeError, match="内网/保留地址"):
        validate_outbound_url("http://internal.example.com/hook", allow_env=ENV)


def test_reject_mixed_resolution(monkeypatch):
    """只要有一个解析结果是内网就拒绝：只拦「全部内网」会被 DNS 轮询绕过。"""
    monkeypatch.setattr(
        outbound, "resolve_host_addresses", lambda host: ["8.8.8.8", "127.0.0.1"]
    )
    with pytest.raises(UrlNotSafeError, match="内网/保留地址"):
        validate_outbound_url("http://mixed.example.com/hook", allow_env=ENV)


def test_reject_dns_failure(monkeypatch):
    """解析不出来时拒绝（无法证明安全就不放行）。"""
    monkeypatch.setattr(outbound, "resolve_host_addresses", lambda host: [])
    with pytest.raises(UrlNotSafeError, match="DNS 解析失败"):
        validate_outbound_url("http://nx.example.com/hook", allow_env=ENV)


def test_allow_public_domain(monkeypatch):
    """解析到公网地址的域名放行。"""
    monkeypatch.setattr(outbound, "resolve_host_addresses", lambda host: ["93.184.216.34"])
    validate_outbound_url("https://hooks.example.com/notify", allow_env=ENV)


def test_whitelist_env_bypasses_check(monkeypatch):
    """白名单里的主机名跳过解析校验（自建内网服务场景）。"""
    monkeypatch.setenv(ENV, "internal.example.com")
    # 即使解析到内网也放行
    monkeypatch.setattr(outbound, "resolve_host_addresses", lambda host: ["10.0.0.5"])
    validate_outbound_url("http://internal.example.com/hook", allow_env=ENV)


def test_whitelist_is_case_insensitive(monkeypatch):
    monkeypatch.setenv(ENV, "Internal.Example.COM")
    monkeypatch.setattr(outbound, "resolve_host_addresses", lambda host: ["10.0.0.5"])
    validate_outbound_url("http://internal.example.com/hook", allow_env=ENV)


def test_whitelist_does_not_cover_ip_literal(monkeypatch):
    """白名单按主机名精确匹配，不覆盖 IP 字面量。"""
    monkeypatch.setenv(ENV, "internal.example.com")
    with pytest.raises(UrlNotSafeError):
        validate_outbound_url("http://10.0.0.5/hook", allow_env=ENV)


# ---------------- 占位符相关（GeoIP 场景） ----------------


def test_require_placeholder():
    with pytest.raises(UrlNotSafeError, match="必须包含"):
        validate_outbound_url("https://api.example.com/json", allow_env=ENV, require_placeholder="{ip}")


def test_placeholder_in_host_rejected():
    """占位符出现在主机名里时无法静态校验真正要连的主机。"""
    with pytest.raises(UrlNotSafeError, match="主机名不能包含占位符"):
        validate_outbound_url(
            "http://{ip}.example.com/x", allow_env=ENV, require_placeholder="{ip}"
        )


def test_placeholder_in_path_allowed(monkeypatch):
    monkeypatch.setattr(outbound, "resolve_host_addresses", lambda host: ["93.184.216.34"])
    validate_outbound_url(
        "http://ip-api.com/json/{ip}", allow_env=ENV, require_placeholder="{ip}"
    )


def test_label_in_error_message():
    """错误信息带上功能名，便于用户定位是哪个配置报错。"""
    with pytest.raises(UrlNotSafeError, match="通知推送地址"):
        validate_outbound_url("http://127.0.0.1/x", allow_env=ENV, label="通知推送地址")


def test_allowed_hosts_parsing(monkeypatch):
    """白名单支持逗号分隔与空白。"""
    monkeypatch.setenv(ENV, " a.com , B.com,, c.com ")
    assert outbound.allowed_hosts(ENV) == {"a.com", "b.com", "c.com"}
    monkeypatch.delenv(ENV, raising=False)
    assert outbound.allowed_hosts(ENV) == set()