"""操作审计：由中间件统一记录写操作（含请求体脱敏），读请求不记录。"""
from __future__ import annotations

import json
import logging
import re
from typing import Any

logger = logging.getLogger(__name__)

AUDIT_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

SENSITIVE_KEYS = (
    "password",
    "token",
    "secret",
    "api_key",
    "apikey",
    "authorization",
    "old_password",
    "new_password",
)
MASK = "******"

MAX_DETAIL_CHARS = 2000

# 权限标签：本平台只有一个管理员角色，这里按前缀标注业务域，便于筛选
_DOMAIN_LABELS: tuple[tuple[str, str], ...] = (
    ("/auth/", "会话"),
    ("/ingest/", "采集"),
    ("/logs/", "日志"),
    ("/alerts/", "告警"),
    ("/rules/", "规则"),
    ("/assets/", "资产"),
    ("/tickets/", "工单"),
    ("/vulns/", "漏洞"),
    ("/intel/", "情报"),
    ("/compliance/", "合规"),
    ("/reports/", "报表"),
    ("/kb/", "知识库"),
    ("/notify/", "通知"),
    ("/trace/", "溯源"),
    ("/correlation/", "关联"),
    ("/admin/", "系统设置"),
)


def domain_of(path: str) -> str:
    """从请求路径判断所属业务域（按段边界匹配 "/域名"）。"""
    for prefix, label in _DOMAIN_LABELS:
        segment = prefix.rstrip("/")
        if path.endswith(segment) or f"{segment}/" in path:
            return label
    return "其他"


def _mask(value: Any, depth: int = 0) -> Any:
    if depth > 4:
        return "..."
    if isinstance(value, dict):
        return {
            key: (MASK if any(word in str(key).lower() for word in SENSITIVE_KEYS) else _mask(item, depth + 1))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_mask(item, depth + 1) for item in value[:10]]
    if isinstance(value, str) and len(value) > 200:
        return value[:200] + "..."
    return value


def mask_payload(raw: bytes, content_type: str = "") -> str | None:
    """把请求体转成脱敏字符串；无法解析或过大时返回 None。"""
    if not raw:
        return None
    if "multipart/form-data" in content_type:
        return "[文件上传，内容未记录]"
    try:
        text = raw.decode("utf-8", errors="ignore")
    except Exception:  # noqa: BLE001 - 任何解码失败都退化为不记录
        return None
    if len(text) > MAX_DETAIL_CHARS * 4:
        text = text[: MAX_DETAIL_CHARS * 4]
    if "json" in content_type:
        try:
            parsed = json.loads(text)
        except ValueError:
            return text[:MAX_DETAIL_CHARS]
        masked = json.dumps(_mask(parsed), ensure_ascii=False)
        return masked[:MAX_DETAIL_CHARS]
    if "=" in text:
        parts = []
        for chunk in text.split("&"):
            key, _, value = chunk.partition("=")
            hit = any(word in key.lower() for word in SENSITIVE_KEYS)
            parts.append(f"{key}={MASK if hit else value}")
        return "&".join(parts)[:MAX_DETAIL_CHARS]
    return text[:MAX_DETAIL_CHARS]


_PATH_SKIP_DETAIL = ("/auth/change-password", "/auth/login")


def detail_for(path: str, raw: bytes, content_type: str) -> str | None:
    if any(path.endswith(skip) for skip in _PATH_SKIP_DETAIL):
        return None
    return mask_payload(raw, content_type)


def action_label(method: str, path: str, status_code: int) -> str:
    verbs = {"POST": "新增/执行", "PUT": "更新", "PATCH": "修改", "DELETE": "删除"}
    domain = domain_of(path)
    verb = verbs.get(method, method)
    outcome = "成功" if status_code < 400 else ("被拒绝" if status_code < 500 else "失败")
    return f"{domain} {verb} {outcome}"


_REDACT_URL_RE = re.compile(r"//[^/@]+:[^/@]+@")


def safe_path(path: str) -> str:
    return _REDACT_URL_RE.sub("//", path)[:300]