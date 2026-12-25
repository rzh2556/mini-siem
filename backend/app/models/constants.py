"""跨模块共用的等级 / 严重度常量。"""
from __future__ import annotations

from typing import get_args

from app.models.schemas import Severity


# 严重度排序权重：数值越大越严重
SEVERITY_ORDER: dict[str, int] = {"low": 1, "medium": 2, "high": 3, "critical": 4}

# 合法严重度（由 Literal 推导；元组顺序即由轻到重）
SEVERITY_VALUES: tuple[str, ...] = tuple(get_args(Severity))
# 便于 O(1) 成员判断
SEVERITY_SET: frozenset[str] = frozenset(SEVERITY_VALUES)


# syslog 数字等级（0-7，越大越不严重）
LEVEL_NUM_MAP: dict[str, str] = {
    "0": "critical", "1": "critical", "2": "error", "3": "warning",
    "4": "info", "5": "info", "6": "info", "7": "info",
}

# Windows 事件 Level（1-5）与文本等级
WINDOWS_LEVEL_MAP: dict[object, str] = {
    1: "critical", 2: "error", 3: "warning", 4: "info", 5: "info",
    "critical": "critical", "error": "error", "warning": "warning", "information": "info",
    "info": "info", "verbose": "info",
}

# Nginx error.log 的等级词
NGINX_LEVEL_MAP: dict[str, str] = {
    "emerg": "critical", "alert": "critical", "crit": "critical",
    "error": "error", "warn": "warning", "notice": "info", "info": "info", "debug": "info",
}

# 安全设备侧的 0-10 分或 high/medium/low 文本 -> 本项目 level
LEVEL_BY_DEVICE_SEVERITY: dict[str, str] = {
    "0": "info", "1": "info", "2": "info", "3": "low",
    "4": "low", "5": "medium", "6": "medium", "7": "high",
    "8": "high", "9": "critical", "10": "critical",
    "unknown": "medium",
    "informational": "info", "info": "info", "low": "low", "medium": "medium",
    "high": "high", "critical": "critical", "very-high": "critical",
}

# Sigma 规范的 level -> 本项目 severity
SIGMA_LEVEL_MAP: dict[str, str] = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "noteworthy": "medium",
    "warning": "medium",
    "low": "low",
    "informational": "low",
    "info": "low",
}


__all__ = [
    "SEVERITY_ORDER",
    "SEVERITY_VALUES",
    "SEVERITY_SET",
    "LEVEL_NUM_MAP",
    "WINDOWS_LEVEL_MAP",
    "NGINX_LEVEL_MAP",
    "LEVEL_BY_DEVICE_SEVERITY",
    "SIGMA_LEVEL_MAP",
]