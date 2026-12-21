"""通用工具函数：IP 校验、字段合并、类型转换等。"""
from __future__ import annotations

import logging
from typing import Any

from app.utils.net import is_valid_ip

logger = logging.getLogger(__name__)


def safe_ip(value: Any) -> str | None:
    """安全提取 IP：非法或为空时返回 None，合法时返回字符串。

    用于替代散落在各解析器中的 ``if value and not is_valid_ip(value): value = None`` 模式。
    """
    s = str(value).strip() if value else ""
    return s if is_valid_ip(s) else None


def merge_parsed(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """合并两段解析结果：override 中的非空字段覆盖 base，空值不覆盖。

    用于 ``build_event()`` 中把解析器产出的字段与调用方传入的 fields 合并：
        parsed = merge_parsed(text_parsed, parsed)
    等价于原来的：
        parsed = {**text_parsed, **{k: v for k, v in parsed.items() if v not in (None, "")}}
    """
    return {**base, **{k: v for k, v in override.items() if v not in (None, "")}}


def coerce_ports(fields: dict[str, Any], *port_keys: str) -> None:
    """把 dict 中指定的端口字段转为 int；转换失败时从 dict 中移除该字段。

    用于 CEF / LEEF / 防火墙日志解析器中统一处理 src_port / dst_port：
        coerce_ports(fields, "src_port", "dst_port")
    """
    for key in port_keys:
        value = fields.get(key)
        if value is None:
            continue
        try:
            fields[key] = int(value)
        except (TypeError, ValueError):
            fields.pop(key, None)