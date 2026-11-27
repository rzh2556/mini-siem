"""操作审计：记录平台上的写操作，满足合规追溯需求。

为什么用中间件而不是在每个接口里手写一行 ``audit.record(...)``：

1. 本项目的写接口分散在 7 个路由模块、几十个函数里，逐个埋点极易漏（新加接口时更容易忘）；
2. 中间件能在**响应之后**拿到状态码与操作人，只记录真正成功（或明确被拒）的写请求，
   不用在业务代码里关心审计；
3. 敏感信息（密码、令牌、密钥）在中间件统一脱敏，避免各处各写一遍规则。

只在「写方法 + 已认证」时才落库：读请求量极大会把审计表撑爆，且合规上也不要求。
"""
from __future__ import annotations

import json
import logging
import re
from typing import Any

logger = logging.getLogger(__name__)

# 需要审计的 HTTP 方法（读请求不记录）
AUDIT_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

# 请求体里必须脱敏的字段名（小写比较，含包含匹配）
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

# 请求体超过该长度只记录前若干字符，避免把大文件内容写进审计表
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
    """从请求路径判断所属业务域。

    用「/域名」+ 段边界匹配而不是包含匹配：``/api/v1/tickets`` 不带尾斜杠，
    包含匹配会漏掉；而单纯 split 又拿不到 ``/admin/...`` 这类多级路径。
    """
    for prefix, label in _DOMAIN_LABELS:
        segment = prefix.rstrip("/")
        # 命中段本身，或命中以该段开头的子路径
        if path.endswith(segment) or f"{segment}/" in path:
            return label
    return "其他"


def _mask(value: Any, depth: int = 0) -> Any:
    """递归脱敏：敏感键整值打码，过深层级直接截断。"""
    if depth > 4:
        return "..."
    if isinstance(value, dict):
        return {
            key: (MASK if any(word in str(key).lower() for word in SENSITIVE_KEYS) else _mask(item, depth + 1))
            for key, item in value.items()
        }
    if isinstance(value, list):
        # 列表只保留前 10 项，避免批量操作写进几千个 ID
        return [_mask(item, depth + 1) for item in value[:10]]
    if isinstance(value, str) and len(value) > 200:
        return value[:200] + "..."
    return value


def mask_payload(raw: bytes, content_type: str = "") -> str | None:
    """把请求体转成可落库的脱敏字符串；无法解析或过大时返回 None。"""
    if not raw:
        return None
    # 文件上传只记录表单字段，不记录文件内容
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
    # 表单（application/x-www-form-urlencoded）：按 & 拆开做键脱敏
    if "=" in text:
        parts = []
        for chunk in text.split("&"):
            key, _, value = chunk.partition("=")
            hit = any(word in key.lower() for word in SENSITIVE_KEYS)
            parts.append(f"{key}={MASK if hit else value}")
        return "&".join(parts)[:MAX_DETAIL_CHARS]
    return text[:MAX_DETAIL_CHARS]


# 审计记录里不记录这些路径的详情（登录密码等已在 mask_payload 处理，这里只兜底）
_PATH_SKIP_DETAIL = ("/auth/change-password", "/auth/login")


def detail_for(path: str, raw: bytes, content_type: str) -> str | None:
    """路径级兜底：改密与登录只记结果，不记请求体。"""
    if any(path.endswith(skip) for skip in _PATH_SKIP_DETAIL):
        return None
    return mask_payload(raw, content_type)


def action_label(method: str, path: str, status_code: int) -> str:
    """生成可读的动作描述，如「告警 更新 成功」。"""
    verbs = {"POST": "新增/执行", "PUT": "更新", "PATCH": "修改", "DELETE": "删除"}
    domain = domain_of(path)
    verb = verbs.get(method, method)
    outcome = "成功" if status_code < 400 else ("被拒绝" if status_code < 500 else "失败")
    return f"{domain} {verb} {outcome}"


_REDACT_URL_RE = re.compile(r"//[^/@]+:[^/@]+@")


def safe_path(path: str) -> str:
    """去掉 URL 里可能出现的凭据片段后再记录。"""
    return _REDACT_URL_RE.sub("//", path)[:300]