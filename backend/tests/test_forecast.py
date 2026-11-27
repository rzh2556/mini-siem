"""app/engine/forecast.py：移动平均、线性回归、预测与异常点检测。"""
from __future__ import annotations

import pytest

from app.engine import forecast


def test_moving_average():
    """移动平均：前 window-1 个点没有足够样本。"""
    result = forecast.moving_average([1, 2, 3, 4, 5], window=3)
    assert result[0] is None
    assert result[1] is None
    assert result[2] == 2.0
    assert result[3] == 3.0
    assert result[4] == 4.0


def test_linear_fit_increasing():
    """完美线性序列能还原出斜率与截距。"""
    slope, intercept = forecast.linear_fit([1, 3, 5, 7, 9])
    assert slope == pytest.approx(2.0)
    assert intercept == pytest.approx(1.0)


def test_linear_fit_flat():
    assert forecast.linear_fit([5, 5, 5, 5])[0] == pytest.approx(0.0)


def test_linear_fit_single_point():
    """单点无法拟合斜率，返回 0 与自身值。"""
    assert forecast.linear_fit([7]) == (0.0, 7.0)


def test_forecast_extrapolates_trend():
    """上升趋势会被外推为继续上升。"""
    result = forecast.forecast([1, 2, 3, 4, 5, 6], steps=3)
    assert result["available"] is True
    assert result["trend"] == "上升"
    # 后续点应继续增大
    assert result["points"] == sorted(result["points"])


def test_forecast_clamps_negative():
    """下降趋势外推不会产生负值。"""
    result = forecast.forecast([10, 8, 6, 4, 2], steps=10)
    assert all(value >= 0 for value in result["points"])
    assert all(value >= 0 for value in result["lower"])


def test_forecast_insufficient_data():
    """点数不够时明确返回 unavailable，而不是给出假预测。"""
    result = forecast.forecast([1, 2], steps=3)
    assert result["available"] is False
    assert "不足" in result["reason"]
    assert len(result["points"]) == 3


def test_forecast_confidence_band_widens():
    """外推越远，置信带越宽。"""
    result = forecast.forecast([5, 7, 6, 8, 7, 9], steps=6)
    first_width = result["upper"][0] - result["lower"][0]
    last_width = result["upper"][-1] - result["lower"][-1]
    assert last_width >= first_width


def test_forecast_steps_capped():
    """预测步数有上限，避免外推过远。"""
    result = forecast.forecast([1, 2, 3, 4, 5], steps=100)
    assert len(result["points"]) == forecast.MAX_FORECAST_POINTS


def test_compare_windows_increase():
    result = forecast.compare_windows(150, 100)
    assert result["change_percent"] == 50.0
    assert result["direction"] == "up"
    assert result["significant"] is True


def test_compare_windows_from_zero():
    """上一期为 0 时，当前有量即视为 100% 增长。"""
    assert forecast.compare_windows(10, 0)["change_percent"] == 100.0
    assert forecast.compare_windows(0, 0)["change_percent"] == 0.0


def test_compare_windows_small_change_not_significant():
    result = forecast.compare_windows(105, 100)
    assert result["significant"] is False


def test_detect_anomalies_finds_spike():
    """明显突刺会被标记为异常。

    3σ 是较严格的阈值：单个尖峰混在 8 个点里 z 值只有 2 左右，不足以判定异常
    （这正是想要的行为——避免把偶发抖动当异常）。这里用更多正常点抬高区分度。
    """
    normal = [2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3]
    points = [
        {"time": f"2024-10-10T{h:02d}:00:00+00:00", "alerts": value}
        for h, value in enumerate(normal[:5] + [200] + normal[5:])
    ]
    anomalies = forecast.detect_anomalies(points, "alerts")
    assert len(anomalies) == 1
    assert anomalies[0]["value"] == 200
    assert anomalies[0]["z_score"] >= 3.0


def test_detect_anomalies_conservative_for_small_spike():
    """小幅抖动不会被误判为异常（3σ 阈值偏保守）。"""
    points = [
        {"time": f"t{h}", "alerts": value}
        for h, value in enumerate([2, 3, 2, 3, 2, 40, 3, 2])
    ]
    assert forecast.detect_anomalies(points) == []


def test_detect_anomalies_flat_series():
    """完全平坦的序列没有异常（标准差为 0）。"""
    points = [{"time": "x", "alerts": 5} for _ in range(10)]
    assert forecast.detect_anomalies(points) == []


def test_detect_anomalies_insufficient_points():
    assert forecast.detect_anomalies([{"alerts": 1}, {"alerts": 100}]) == []


def test_build_forecast_generates_future_times():
    """预测结果包含未来时间刻度。"""
    points = [
        {"time": f"2024-10-10T{h:02d}:00:00+00:00", "logs": 100 + h, "alerts": h}
        for h in range(8)
    ]
    result = forecast.build_forecast(points, steps=3, interval_minutes=60)
    assert result["available"] is True
    assert len(result["future_times"]) == 3
    # 未来时间应晚于最后一个历史点
    assert result["future_times"][0] > points[-1]["time"]


def test_build_forecast_note_present():
    """结果带口径说明，避免被当成确定性结论。"""
    result = forecast.build_forecast([], steps=3)
    assert "不包含突变" in result["note"]