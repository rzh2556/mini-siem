"""风险量化：风险分 = 威胁等级权重 × 资产重要性权重 × 时间衰减 × 次数系数，落库保存以便排序。"""
from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

# 威胁等级默认权重：与本项目的 4 级 severity 对应
DEFAULT_SEVERITY_WEIGHTS: dict[str, float] = {
    "critical": 10.0,
    "high": 6.0,
    "medium": 3.0,
    "low": 1.0,
}

# 资产重要性 1~5 -> 权重；未登记为资产时使用 1.0（中性，不奖不罚）
DEFAULT_IMPORTANCE_WEIGHTS: dict[str, float] = {
    "1": 0.5,
    "2": 0.8,
    "3": 1.0,
    "4": 1.5,
    "5": 2.0,
}
UNKNOWN_ASSET_WEIGHT = 1.0

# 时间衰减半衰期（小时）：24 小时后风险分减半
DEFAULT_HALF_LIFE_HOURS = 24.0
MAX_COUNT_FACTOR = 3.0

# 风险等级划分阈值（按风险分）
RISK_LEVEL_THRESHOLDS: tuple[tuple[float, str], ...] = (
    (40.0, "critical"),
    (20.0, "high"),
    (8.0, "medium"),
    (0.0, "low"),
)

# 计算「满分基线」用的参考值：一条刚发生、高频、作用于最高重要性资产的 critical 告警
_REFERENCE_COUNT = 1000


@dataclass
class RiskParams:

    severity_weights: dict[str, float]
    importance_weights: dict[str, float]
    half_life_hours: float

    @classmethod
    def from_settings(cls, settings: Any) -> "RiskParams":
        return cls(
            severity_weights=_override(
                DEFAULT_SEVERITY_WEIGHTS,
                getattr(settings, "risk_severity_weights", None),
            ),
            importance_weights=_override(
                DEFAULT_IMPORTANCE_WEIGHTS,
                getattr(settings, "risk_importance_weights", None),
            ),
            half_life_hours=_positive(
                getattr(settings, "risk_half_life_hours", None), DEFAULT_HALF_LIFE_HOURS
            ),
        )

    def severity_weight(self, severity: str | None) -> float:
        key = (severity or "medium").strip().lower()
        return self.severity_weights.get(key, DEFAULT_SEVERITY_WEIGHTS["medium"])

    def importance_weight(self, importance: int | None) -> float:
        if not importance:
            return UNKNOWN_ASSET_WEIGHT
        key = str(int(importance))
        return self.importance_weights.get(key, UNKNOWN_ASSET_WEIGHT)


def _override(defaults: dict[str, float], value: Any) -> dict[str, float]:
    result = dict(defaults)
    if isinstance(value, dict):
        for key, weight in value.items():
            try:
                result[str(key)] = float(weight)
            except (TypeError, ValueError):
                continue
    return result


def _positive(value: Any, default: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return number if number > 0 else default


def count_factor(count: int) -> float:
    return min(MAX_COUNT_FACTOR, math.log2(1 + max(0, int(count or 0))))


def decay_factor(observed_at: datetime, half_life_hours: float) -> float:
    reference = datetime.now(timezone.utc)
    moment = observed_at if observed_at.tzinfo else observed_at.replace(tzinfo=timezone.utc)
    elapsed_hours = max(0.0, (reference - moment).total_seconds() / 3600.0)
    return math.pow(0.5, elapsed_hours / max(half_life_hours, 0.001))


def score(
    params: RiskParams,
    severity: str | None,
    importance: int | None,
    event_time: datetime,
    count: int = 1,
) -> tuple[float, str]:
    value = (
        params.severity_weight(severity)
        * params.importance_weight(importance)
        * decay_factor(event_time, params.half_life_hours)
        * count_factor(count)
    )
    value = round(value, 2)
    return value, level_for(value)


def level_for(value: float) -> str:
    for threshold, level in RISK_LEVEL_THRESHOLDS:
        if value >= threshold:
            return level
    return "low"


def max_reference_score(params: RiskParams) -> float:
    return (
        params.severity_weight("critical")
        * max(params.importance_weights.values() or [UNKNOWN_ASSET_WEIGHT])
        * 1.0
        * count_factor(_REFERENCE_COUNT)
    )


def safety_score(params: RiskParams, total_risk: float) -> float:
    reference = max(max_reference_score(params), 0.001)
    ratio = (total_risk or 0.0) / reference
    return round(100.0 / (1.0 + ratio), 1)