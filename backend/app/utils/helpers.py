"""通用工具函数：IP 校验、字段合并、类型转换等。"""
from __future__ import annotations

import logging
from typing import Any

from app.utils.net import is_valid_ip

logger = logging.getLogger(__name__)


def safe_ip(value: Any) -> str | None:
    s = str(value).strip() if value else ""
    return s if is_valid_ip(s) else None


def merge_parsed(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    return {**base, **{k: v for k, v in override.items() if v not in (None, "")}}


def coerce_ports(fields: dict[str, Any], *port_keys: str) -> None:
    for key in port_keys:
        value = fields.get(key)
        if value is None:
            continue
        try:
            fields[key] = int(value)
        except (TypeError, ValueError):
            fields.pop(key, None)