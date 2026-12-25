"""异常行为检测（无监督）：用登录时段/频率/来源多样性统计基线发现偏离，结果只作为线索。"""
from __future__ import annotations

import logging
import math
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger(__name__)

# 建立基线所需的最少样本数：太少会把偶发行为当成常态
MIN_SAMPLES = 20
# 标准差倍数阈值
SIGMA_THRESHOLD = 3.0
# 时段异常的最低置信要求：该账号至少要覆盖过一定数量的小时才算有常态
MIN_HOURS_OBSERVED = 6
# 新来源 IP 的告警阈值
NEW_SOURCE_THRESHOLD = 10


def _parse_hour(value: Any) -> int | None:
    if not value:
        return None
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.hour


def build_baseline(events: list[dict[str, Any]]) -> dict[str, Any]:
    if len(events) < MIN_SAMPLES:
        return {
            "available": False,
            "reason": f"样本不足（需要至少 {MIN_SAMPLES} 条登录记录，当前 {len(events)} 条）",
            "samples": len(events),
        }

    hours_by_user: dict[str, dict[int, int]] = {}
    hourly_counts: dict[str, int] = {}
    sources_by_user: dict[str, set[str]] = {}

    for event in events:
        user = str(event.get("user") or "-")
        hour = _parse_hour(event.get("first_seen") or event.get("last_seen"))
        if hour is not None:
            bucket = hours_by_user.setdefault(user, {})
            bucket[hour] = bucket.get(hour, 0) + 1
            hourly_counts[f"{hour}"] = hourly_counts.get(f"{hour}", 0) + 1
        src_ip = event.get("src_ip")
        if src_ip:
            sources_by_user.setdefault(user, set()).add(str(src_ip))

    counts = list(hourly_counts.values())
    mean = sum(counts) / len(counts) if counts else 0.0
    variance = sum((value - mean) ** 2 for value in counts) / len(counts) if counts else 0.0
    std = math.sqrt(variance)

    return {
        "available": True,
        "samples": len(events),
        "hours_by_user": {
            user: sorted(bucket.keys()) for user, bucket in hours_by_user.items()
        },
        "hourly_mean": round(mean, 2),
        "hourly_std": round(std, 2),
        "sources_by_user": {
            user: len(sources) for user, sources in sources_by_user.items()
        },
        "built_at": datetime.now(timezone.utc).isoformat(),
    }


def score_event(
    baseline: dict[str, Any], event: dict[str, Any], known_source: bool | None = None
) -> list[str]:
    if not baseline.get("available"):
        return []

    reasons: list[str] = []
    user = str(event.get("user") or "-")
    hour = _parse_hour(event.get("first_seen") or event.get("last_seen"))

    observed_hours = baseline.get("hours_by_user", {}).get(user)
    if hour is not None and observed_hours and len(observed_hours) >= MIN_HOURS_OBSERVED:
        if hour not in observed_hours:
            preview = "/".join(str(item).zfill(2) for item in observed_hours[:8])
            reasons.append(f"账号 {user} 首次在 {hour:02d} 时登录（历史仅出现在 {preview} 时）")

    known_sources = baseline.get("sources_by_user", {}).get(user, 0)
    if (
        known_source is False
        and event.get("src_ip")
        and 0 < known_sources < NEW_SOURCE_THRESHOLD
    ):
        reasons.append(f"账号 {user} 从新的来源 IP {event.get('src_ip')} 登录")

    return reasons


def detect_burst(baseline: dict[str, Any], current_hour_count: int) -> str | None:
    if not baseline.get("available"):
        return None
    mean = float(baseline.get("hourly_mean") or 0)
    std = float(baseline.get("hourly_std") or 0)
    if std <= 0:
        return None
    z = (current_hour_count - mean) / std
    if z >= SIGMA_THRESHOLD:
        return (
            f"当前小时登录量 {current_hour_count}，远超基线均值 {mean}（{round(z, 1)} 个标准差）"
        )
    return None


def summarize_baseline(baseline: dict[str, Any]) -> dict[str, Any]:
    if not baseline.get("available"):
        return {
            "available": False,
            "reason": baseline.get("reason", "无法建立基线"),
            "samples": baseline.get("samples", 0),
        }
    hours_by_user = baseline.get("hours_by_user", {})
    return {
        "available": True,
        "samples": baseline.get("samples", 0),
        "hourly_mean": baseline.get("hourly_mean"),
        "hourly_std": baseline.get("hourly_std"),
        "users": [
            {
                "user": user,
                "active_hours": len(hours),
                "sources": baseline.get("sources_by_user", {}).get(user, 0),
            }
            for user, hours in sorted(hours_by_user.items(), key=lambda item: -len(item[1]))
        ][:20],
        "built_at": baseline.get("built_at"),
    }