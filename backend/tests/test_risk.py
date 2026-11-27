"""app/engine/risk.py：风险评分模型的各因子、归一化与等级划分。"""
from __future__ import annotations

import math
from datetime import datetime, timedelta, timezone

import pytest

from app.engine import risk
from app.engine.risk import RiskParams, count_factor, decay_factor, level_for, safety_score, score

UTC = timezone.utc


@pytest.fixture
def params() -> RiskParams:
    """默认权重参数。"""

    class _Settings:
        risk_half_life_hours = 24.0
        risk_severity_weights = {}
        risk_importance_weights = {}

    return RiskParams.from_settings(_Settings())


def test_default_weights(params):
    """默认权重与文档一致。"""
    assert params.severity_weight("critical") == 10.0
    assert params.severity_weight("high") == 6.0
    assert params.severity_weight("medium") == 3.0
    assert params.severity_weight("low") == 1.0
    assert params.importance_weight(1) == 0.5
    assert params.importance_weight(5) == 2.0


def test_unknown_severity_and_asset(params):
    """未知等级按 medium；未登记资产用中性权重 1.0。"""
    assert params.severity_weight(None) == 3.0
    assert params.severity_weight("weird") == 3.0
    assert params.importance_weight(None) == 1.0
    assert params.importance_weight(0) == 1.0


def test_count_factor_is_logarithmic_and_capped():
    """次数系数为 log2(1+count)，封顶 3。"""
    assert count_factor(0) == 0.0
    assert count_factor(1) == pytest.approx(1.0)
    assert count_factor(3) == pytest.approx(2.0)
    assert count_factor(7) == pytest.approx(3.0)
    # 远超封顶点数后不再增长
    assert count_factor(1000) == 3.0


def test_decay_factor_halves_after_half_life():
    """经过一个半衰期，衰减系数减半。"""
    with patch_now(datetime(2024, 10, 10, 12, 0, tzinfo=UTC)):
        fresh = decay_factor(datetime(2024, 10, 10, 12, 0, tzinfo=UTC), 24.0)
        twenty_four = decay_factor(datetime(2024, 10, 9, 12, 0, tzinfo=UTC), 24.0)
        forty_eight = decay_factor(datetime(2024, 10, 8, 12, 0, tzinfo=UTC), 24.0)
    assert fresh == pytest.approx(1.0)
    assert twenty_four == pytest.approx(0.5)
    assert forty_eight == pytest.approx(0.25)


def test_decay_factor_future_time_treated_as_now():
    """未来时间戳按「刚发生」处理，系数不超过 1（防止用未来时间刷分）。"""
    with patch_now(datetime(2024, 10, 10, 12, 0, tzinfo=UTC)):
        future = decay_factor(datetime(2030, 1, 1, tzinfo=UTC), 24.0)
    assert future == 1.0


def test_score_combines_all_factors(params):
    """分数 = 等级权重 × 重要性权重 × 衰减 × 次数，四因子相乘。"""
    with patch_now(datetime(2024, 10, 10, 12, 0, tzinfo=UTC)):
        value, level = score(
            params,
            severity="critical",
            importance=5,
            event_time=datetime(2024, 10, 10, 12, 0, tzinfo=UTC),
            count=3,
        )
    # 10 × 2.0 × 1.0 × log2(4)=2 -> 40
    assert value == pytest.approx(40.0)
    assert level == "critical"


def test_higher_importance_scores_higher(params):
    """同等条件下资产越重要，风险分越高。"""
    moment = datetime.now(UTC)
    low, _ = score(params, "high", 1, moment, 1)
    high, _ = score(params, "high", 5, moment, 1)
    unknown, _ = score(params, "high", 0, moment, 1)
    assert low < unknown < high


def test_old_alerts_score_lower(params):
    """越久远的告警风险分越低。"""
    fresh, _ = score(params, "high", 3, datetime.now(UTC), 1)
    old, _ = score(params, "high", 3, datetime.now(UTC) - timedelta(days=5), 1)
    assert old < fresh


def test_level_thresholds():
    """等级按阈值划分：40/20/8/0。"""
    assert level_for(100.0) == "critical"
    assert level_for(40.0) == "critical"
    assert level_for(39.99) == "high"
    assert level_for(20.0) == "high"
    assert level_for(8.0) == "medium"
    assert level_for(7.99) == "low"
    assert level_for(0.0) == "low"


def test_settings_override_weights():
    """后台传入的权重可以覆盖默认值，非法值被忽略。"""

    class _Settings:
        risk_half_life_hours = 6
        risk_severity_weights = {"critical": 20, "high": "bad"}
        risk_importance_weights = {"5": 5.0}

    params = RiskParams.from_settings(_Settings())
    assert params.half_life_hours == 6
    assert params.severity_weight("critical") == 20
    # 非法值保留默认
    assert params.severity_weight("high") == 6.0
    assert params.importance_weight(5) == 5.0
    # 未覆盖的保持默认
    assert params.importance_weight(1) == 0.5


def test_invalid_half_life_falls_back():
    """半衰期非法（0 / 负数 / 非数字）回落到默认 24 小时。"""

    class _Settings:
        risk_half_life_hours = 0
        risk_severity_weights = None
        risk_importance_weights = None

    assert RiskParams.from_settings(_Settings()).half_life_hours == 24.0


def test_safety_score_high_when_no_risk(params):
    """没有风险时安全评分为 100。"""
    assert safety_score(params, 0.0) == 100.0


def test_safety_score_decreases_with_risk(params):
    """风险越高安全评分越低，且始终为正（饱和曲线）。"""
    reference = risk.max_reference_score(params)
    half = safety_score(params, reference)
    double = safety_score(params, reference * 2)
    huge = safety_score(params, reference * 1000)
    assert 0 < huge < double < half < 100
    assert half == pytest.approx(50.0, abs=0.1)


def test_score_is_rounded(params):
    """分数保留两位小数，避免浮点误差影响等级判定。"""
    moment = datetime.now(UTC)
    value, _ = score(params, "medium", 2, moment, 5)
    assert round(value, 2) == value


# ---------------- 辅助 ----------------


class patch_now:
    """把 risk.decay_factor 用到的时间基准固定住，便于断言。"""

    def __init__(self, moment: datetime) -> None:
        self.moment = moment
        self._original = None

    def __enter__(self):
        self._original = risk.datetime

        class _Frozen:
            @staticmethod
            def now(tz=None):
                return self.moment if tz is None else self.moment.astimezone(tz)

        risk.datetime = _Frozen  # type: ignore[assignment]
        return self

    def __exit__(self, *exc):
        risk.datetime = self._original  # type: ignore[assignment]
        return False