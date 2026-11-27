"""app/system/audit.py：审计动作描述与请求体脱敏。"""
from __future__ import annotations

import json

from app.system.audit import (
    MASK,
    action_label,
    detail_for,
    domain_of,
    mask_payload,
    safe_path,
)


def test_domain_of_known_paths():
    assert domain_of("/api/v1/alerts/123") == "告警"
    assert domain_of("/api/v1/assets/1") == "资产"
    assert domain_of("/api/v1/tickets") == "工单"
    assert domain_of("/api/v1/admin/settings") == "系统设置"
    assert domain_of("/api/v1/unknown") == "其他"


def test_action_label_includes_outcome():
    """动作描述带业务域与结果，便于直接用肉眼扫审计表。"""
    assert action_label("POST", "/api/v1/alerts/1/ban", 200) == "告警 新增/执行 成功"
    assert action_label("DELETE", "/api/v1/logs/1", 403) == "日志 删除 被拒绝"
    assert action_label("PUT", "/api/v1/admin/settings", 500) == "系统设置 更新 失败"


def test_mask_payload_masks_sensitive_keys():
    """密码 / 令牌 / 密钥类字段整值打码。"""
    raw = json.dumps(
        {
            "username": "admin",
            "password": "secret123",
            "agent_token": "abcdef",
            "api_key": "k-123",
            "nested": {"new_password": "x", "keep": "ok"},
        }
    ).encode()
    masked = mask_payload(raw, "application/json")
    assert "secret123" not in masked
    assert "abcdef" not in masked
    assert "k-123" not in masked
    assert MASK in masked
    # 非敏感字段保持原样
    assert "admin" in masked
    assert "ok" in masked


def test_mask_payload_form_urlencoded():
    """表单请求同样按字段名脱敏。"""
    masked = mask_payload(b"username=admin&password=p%40ss", "application/x-www-form-urlencoded")
    assert "p%40ss" not in masked
    assert "username=admin" in masked


def test_mask_payload_list_truncated():
    """批量 ID 列表只保留前 10 项，避免审计表被大数组撑大。"""
    raw = json.dumps({"ids": [str(i) for i in range(100)]}).encode()
    masked = mask_payload(raw, "application/json")
    assert len(json.loads(masked)["ids"]) == 10


def test_mask_payload_multipart_skips_content():
    """文件上传不记录内容。"""
    assert "未记录" in mask_payload(b"\x00binary", "multipart/form-data; boundary=x")


def test_detail_for_skips_password_endpoints():
    """登录与改密接口不记录请求体。"""
    assert detail_for("/api/v1/auth/login", b'{"password":"x"}', "application/json") is None
    assert (
        detail_for("/api/v1/auth/change-password", b'{"new_password":"x"}', "application/json")
        is None
    )
    assert detail_for("/api/v1/rules", b'{"id":"r"}', "application/json") is not None


def test_domain_of_matches_substring_for_versioned_prefix():
    """路径判断不依赖固定 API 前缀，便于将来换版本号。"""
    assert domain_of("/api/v2/compliance/checks") == "合规"


def test_detail_for_truncates_long_body():
    """超长请求体只截取一部分。"""
    body = json.dumps({"content": "x" * 5000}).encode()
    detail = detail_for("/api/v1/kb", body, "application/json")
    assert detail is not None
    assert len(detail) <= 2000