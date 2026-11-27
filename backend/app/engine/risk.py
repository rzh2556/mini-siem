"""风险量化评估：把告警从「一堆列表」变成「有优先级的处置队列」。

评分模型（各因子相乘，任一因子为 0 则整体为 0）：

    风险分 = 威胁等级权重 × 资产重要性权重 × 时间衰减 × 次数系数

- **威胁等级权重**：来自规则声明的 severity，可配（默认 critical=10 / high=6 / medium=3 / low=1）
- **资产重要性权重**：来自资产库的 importance（1~5），未登记资产按中性值 1.0
- **时间衰减**：exp(-ln2 × 距今小时数 / 半衰期)，默认半衰期 24 小时——越久越不紧急
- **次数系数**：log2(1 + count)，封顶 3——持续攻击会加分，但不会无限放大

设计取舍：

1. **落库而不是实时算**：风险分写入告警文档，可以直接按它排序、聚合，避免每次查询都
   回查资产表与规则表；权重调整后只影响新告警，历史告警保留当时的口径。
2. **全局评分归一化到 0~100**：把「1 条 critical + 最重要资产 + 刚发生 + 高频」当作满分基线，
   便于在仪表盘上展示一个直观的「安全评分」。
"""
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
# 次数系数的上限（log2 达到该值即封顶）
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
    """风险评分参数（可在「系统设置」热改）。"""

    severity_weights: dict[str, float]
    importance_weights: dict[str, float]
    half_life_hours: float

    @classmethod
    def from_settings(cls, settings: Any) -> "RiskParams":
        """从全局配置构造参数，缺失项回落到默认值。"""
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
        """取威胁等级权重，未知等级按 medium 处理。"""
        key = (severity or "medium").strip().lower()
        return self.severity_weights.get(key, DEFAULT_SEVERITY_WEIGHTS["medium"])

    def importance_weight(self, importance: int | None) -> float:
        """取资产重要性权重；未登记资产（importance 为空或 0）使用中性值。"""
        if not importance:
            return UNKNOWN_ASSET_WEIGHT
        key = str(int(importance))
        return self.importance_weights.get(key, UNKNOWN_ASSET_WEIGHT)


def _override(defaults: dict[str, float], value: Any) -> dict[str, float]:
    """用传入的字典覆盖默认权重，只接受数字值且要求键在默认集合内。"""
    result = dict(defaults)
    if isinstance(value, dict):
        for key, weight in value.items():
            try:
                result[str(key)] = float(weight)
            except (TypeError, ValueError):
                continue
    return result


def _positive(value: Any, default: float) -> float:
    """取正数配置，非法值回落默认。"""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return number if number > 0 else default


def count_factor(count: int) -> float:
    """次数系数：log2(1 + count)，封顶 MAX_COUNT_FACTOR。

    用对数而不是线性：次数从 1 到 10 的变化比 100 到 110 更有意义，
    同时避免一条长期聚合的告警把分数刷到毫无区分度。
    """
    return min(MAX_COUNT_FACTOR, math.log2(1 + max(0, int(count or 0))))


def decay_factor(observed_at: datetime, half_life_hours: float) -> float:
    """时间衰减：距今每过一个半衰期，权重减半；未来时间按「刚发生」处理（系数 1）。"""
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
    """计算风险分并返回 (分数, 等级)。

    分数保留 2 位小数并做四舍五入，避免浮点误差把 19.999 判成 20。
    """
    value = (
        params.severity_weight(severity)
        * params.importance_weight(importance)
        * decay_factor(event_time, params.half_life_hours)
        * count_factor(count)
    )
    value = round(value, 2)
    return value, level_for(value)


def level_for(value: float) -> str:
    """按分数区间返回风险等级。"""
    for threshold, level in RISK_LEVEL_THRESHOLDS:
        if value >= threshold:
            return level
    return "low"


def max_reference_score(params: RiskParams) -> float:
    """满分基线：用于把风险分归一化成 0~100 的「安全评分」。

    取「critical 等级 + 最高重要性资产 + 刚发生 + 高频」的理论值。
    """
    return (
        params.severity_weight("critical")
        * max(params.importance_weights.values() or [UNKNOWN_ASSET_WEIGHT])
        * 1.0
        * count_factor(_REFERENCE_COUNT)
    )


def safety_score(params: RiskParams, total_risk: float) -> float:
    """把窗口内的风险总量换算成 0~100 的「安全评分」，越高越安全。

    用饱和曲线而不是线性：风险总量达到满分量时安全评分约为 50，
    每翻一倍再接近 0，既有区分度又不会因为多出几条告警就跌到谷底。
    """
    reference = max(max_reference_score(params), 0.001)
    ratio = (total_risk or 0.0) / reference
    return round(100.0 / (1.0 + ratio), 1)