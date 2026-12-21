"""时间处理公共工具：相对时间解析、时区解析、时间格式常量。"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

import logging

logger = logging.getLogger(__name__)

# 相对时间正则：30m / 24h / 7d / 3600s
INTERVAL_RE = re.compile(r"^(?P<num>\d+)(?P<unit>[smhd])$")

# 单位秒数映射（与 INTERVAL_RE 捕获组 .group("unit") 对应）
UNIT_SECONDS: dict[str, int] = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def resolve_local_tz(*tz_names: str) -> timezone | ZoneInfo:
    """获取本地时区对象：按候选顺序尝试，系统缺少时区数据库时退化固定 UTC+8。

    调用方传入配置项值与兜底值，例如：
        resolve_local_tz(settings.local_timezone, "Asia/Shanghai")
    """
    for tz_name in tz_names:
        if not tz_name:
            continue
        try:
            return ZoneInfo(tz_name)
        except Exception:  # noqa: BLE001 - 精简镜像/Windows 可能缺少 tzdata
            logger.warning("时区 %s 不可用，尝试下一个候选时区", tz_name)
    return timezone(timedelta(hours=8))


def parse_relative_time(value: str) -> datetime | None:
    """解析相对时间字符串（如 30m / 24h / 7d），返回过去的 UTC datetime；无法解析时返回 None。"""
    value = (value or "").strip()
    if match := INTERVAL_RE.match(value):
        seconds = int(match.group("num")) * UNIT_SECONDS[match.group("unit")]
        return datetime.now(timezone.utc) - timedelta(seconds=seconds)
    return None


def parse_time(value: str | None) -> datetime | None:
    """解析时间参数：支持 ISO8601 与相对时间（如 30m / 24h / 7d）。"""
    if not value:
        return None
    # 先试相对时间
    if (result := parse_relative_time(value)) is not None:
        return result
    # 再试 ISO8601
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def parse_interval_to_seconds(value: str | None) -> int:
    """把 10m / 1h / 1d 这类固定间隔转换成秒数，无法解析时按 1 小时处理。"""
    value = (value or "").strip()
    if match := INTERVAL_RE.match(value):
        return int(match.group("num")) * UNIT_SECONDS[match.group("unit")]
    return 3600


def to_epoch(value: Any) -> float:
    """把 ISO8601 时间字符串或数字转换成 Unix 秒；格式非法时抛出 ValueError（由接口转 400）。"""
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"时间格式无效：{value!r}（需要 ISO8601，例如 2025-10-12T10:00:00+08:00）"
        ) from exc