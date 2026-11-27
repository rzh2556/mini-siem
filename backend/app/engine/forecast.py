"""趋势预测：基于历史态势数据预测未来变化，并给出异常预警。

只用纯 Python 统计方法，不引入 numpy / 机器学习依赖——这类时序数据的规律很简单
（趋势 + 周期 + 噪声），复杂模型收益有限而依赖成本很高：

- **移动平均**：抹平噪声，看出基线水平；
- **线性回归**：拟合趋势斜率，用于外推未来 N 个点；
- **标准差带**：用历史残差的标准差构造置信区间，超出即视为异常；
- **环比预警**：与上一个同长度窗口对比，涨跌幅度超阈值时给出预警。

明确的口径：预测只是「按当前趋势外推」，不包含因果与突变，界面上要标明这一点。
"""
from __future__ import annotations

import logging
import math
from datetime import datetime, timedelta, timezone
from typing import Any

logger = logging.getLogger(__name__)

# 预测点数上限（避免外推过远导致结果失去意义）
MAX_FORECAST_POINTS = 24
# 判定「显著变化」的默认阈值（百分比）
DEFAULT_SIGNIFICANT_CHANGE = 30.0
# 至少需要多少个历史点才能拟合
MIN_POINTS_FOR_TREND = 4


def moving_average(values: list[float], window: int = 3) -> list[float | None]:
    """计算移动平均；前 window-1 个点没有足够样本，返回 None。"""
    window = max(1, window)
    result: list[float | None] = []
    for index in range(len(values)):
        if index + 1 < window:
            result.append(None)
            continue
        chunk = values[index + 1 - window : index + 1]
        result.append(round(sum(chunk) / len(chunk), 2))
    return result


def linear_fit(values: list[float]) -> tuple[float, float]:
    """最小二乘拟合 y = slope * x + intercept，返回 (slope, intercept)。"""
    n = len(values)
    if n < 2:
        return 0.0, (values[0] if values else 0.0)
    xs = list(range(n))
    mean_x = sum(xs) / n
    mean_y = sum(values) / n
    denominator = sum((x - mean_x) ** 2 for x in xs)
    if denominator == 0:
        return 0.0, mean_y
    slope = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, values)) / denominator
    intercept = mean_y - slope * mean_x
    return slope, intercept


def residual_std(values: list[float], slope: float, intercept: float) -> float:
    """拟合残差的标准差，用于构造预测置信带。"""
    if len(values) < 2:
        return 0.0
    squares = [(y - (slope * x + intercept)) ** 2 for x, y in enumerate(values)]
    return math.sqrt(sum(squares) / len(squares))


def forecast(values: list[float], steps: int = 6) -> dict[str, Any]:
    """对序列做线性外推预测，返回预测点与置信带。

    负数一律截断到 0：日志量/告警量不可能是负数，线性外推很容易越界。
    """
    steps = max(1, min(steps, MAX_FORECAST_POINTS))
    if len(values) < MIN_POINTS_FOR_TREND:
        # 历史点太少，无法给出有意义的趋势，返回「持平」预测
        last = values[-1] if values else 0.0
        return {
            "available": False,
            "reason": f"历史数据不足（需要至少 {MIN_POINTS_FOR_TREND} 个点，当前 {len(values)} 个）",
            "slope": 0.0,
            "points": [round(max(0.0, last), 2)] * steps,
            "lower": [round(max(0.0, last), 2)] * steps,
            "upper": [round(max(0.0, last), 2)] * steps,
        }

    slope, intercept = linear_fit(values)
    std = residual_std(values, slope, intercept)
    n = len(values)
    points: list[float] = []
    lower: list[float] = []
    upper: list[float] = []
    for step in range(1, steps + 1):
        x = n - 1 + step
        predicted = slope * x + intercept
        # 外推越远不确定性越大：置信带按 sqrt(step) 扩张
        spread = std * math.sqrt(step)
        points.append(round(max(0.0, predicted), 2))
        lower.append(round(max(0.0, predicted - 1.96 * spread), 2))
        upper.append(round(max(0.0, predicted + 1.96 * spread), 2))

    return {
        "available": True,
        "slope": round(slope, 4),
        "points": points,
        "lower": lower,
        "upper": upper,
        "residual_std": round(std, 2),
        "trend": _trend_label(slope),
    }


def _trend_label(slope: float) -> str:
    """把斜率转成可读的趋势描述。"""
    if slope > 0.5:
        return "上升"
    if slope < -0.5:
        return "下降"
    return "平稳"


def compare_windows(current: float, previous: float) -> dict[str, Any]:
    """环比对比：返回变化率与是否显著。"""
    if previous <= 0:
        change = 100.0 if current > 0 else 0.0
    else:
        change = (current - previous) / previous * 100
    return {
        "current": round(current, 2),
        "previous": round(previous, 2),
        "change_percent": round(change, 1),
        "significant": abs(change) >= DEFAULT_SIGNIFICANT_CHANGE,
        "direction": "up" if change > 0 else ("down" if change < 0 else "flat"),
    }


def detect_anomalies(points: list[dict[str, Any]], field: str = "alerts") -> list[dict[str, Any]]:
    """用「偏离移动均值超过 k 倍标准差」标记历史序列里的异常点。

    对告警量这种稀疏且有突刺的数据，3σ 会比固定阈值更贴合每台主机的实际水平。
    """
    values = [float(point.get(field) or 0) for point in points]
    if len(values) < MIN_POINTS_FOR_TREND:
        return []
    mean = sum(values) / len(values)
    variance = sum((value - mean) ** 2 for value in values) / len(values)
    std = math.sqrt(variance)
    if std <= 0:
        return []

    anomalies: list[dict[str, Any]] = []
    for index, value in enumerate(values):
        z = (value - mean) / std
        if z >= 3.0:
            anomalies.append(
                {
                    "index": index,
                    "time": points[index].get("time"),
                    "value": value,
                    "z_score": round(z, 2),
                    "message": f"{field} 达到 {value}，偏离均值 {round(mean, 1)} 达 {round(z, 1)} 个标准差",
                }
            )
    return anomalies


def build_forecast(
    points: list[dict[str, Any]], steps: int = 6, interval_minutes: int = 60
) -> dict[str, Any]:
    """把趋势接口返回的时序点转成完整预测结果（含未来时间轴）。"""
    alert_values = [float(point.get("alerts") or 0) for point in points]
    log_values = [float(point.get("logs") or 0) for point in points]

    alert_forecast = forecast(alert_values, steps)
    log_forecast = forecast(log_values, steps)

    # 生成未来的时间刻度
    future_times: list[str] = []
    if points:
        try:
            last_time = datetime.fromisoformat(str(points[-1]["time"]).replace("Z", "+00:00"))
        except (TypeError, ValueError, KeyError):
            last_time = datetime.now(timezone.utc)
        future_times = [
            (last_time + timedelta(minutes=interval_minutes * (step + 1))).isoformat()
            for step in range(steps)
        ]

    return {
        "available": alert_forecast["available"],
        "steps": steps,
        "interval_minutes": interval_minutes,
        "alerts": alert_forecast,
        "logs": log_forecast,
        "future_times": future_times,
        "anomalies": detect_anomalies(points, "alerts"),
        "note": "预测基于历史趋势线性外推，不包含突变因素，仅供容量与值班安排参考",
    }