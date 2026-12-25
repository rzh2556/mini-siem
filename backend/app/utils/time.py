"""时间处理公共工具：相对时间解析、时区解析、时间格式常量。"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

import logging

logger = logging.getLogger(__name__)

INTERVAL_RE = re.compile(r"^(?P<num>\d+)(?P<unit>[smhd])$")

UNIT_SECONDS: dict[str, int] = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def resolve_local_tz(*tz_names: str) -> timezone | ZoneInfo:
    """获取本地时区对象；系统缺少时区数据库时退化为固定 UTC+8。"""
    for tz_name in tz_names:
        if not tz_name:
            continue
        try:
            return ZoneInfo(tz_name)
        except Exception:  # noqa: BLE001 - 精简镜像/Windows 可能缺少 tzdata
            logger.warning("时区 %s 不可用，尝试下一个候选时区", tz_name)
    return timezone(timedelta(hours=8))


def parse_relative_time(value: str) -> datetime | None:
    value = (value or "").strip()
    if match := INTERVAL_RE.match(value):
        seconds = int(match.group("num")) * UNIT_SECONDS[match.group("unit")]
        return datetime.now(timezone.utc) - timedelta(seconds=seconds)
    return None


def parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    if (result := parse_relative_time(value)) is not None:
        return result
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def parse_interval_to_seconds(value: str | None) -> int:
    value = (value or "").strip()
    if match := INTERVAL_RE.match(value):
        return int(match.group("num")) * UNIT_SECONDS[match.group("unit")]
    return 3600


def to_epoch(value: Any) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"时间格式无效：{value!r}（需要 ISO8601，例如 2025-10-12T10:00:00+08:00）"
        ) from exc