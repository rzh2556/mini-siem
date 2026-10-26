"""app/engine/matcher.py：规则引擎的匹配、条件语义、时间窗与命名分组提取。"""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.engine.matcher import RuleEngine
from app.models.schemas import (
    LogEvent,
    Rule,
    RuleCondition,
    ThresholdConfig,
    TimeWindowConfig,
)

UTC = timezone.utc


def make_rule(**overrides) -> Rule:
    data = {"id": "r1", "name": "Rule One", "severity": "high"}
    data.update(overrides)
    return Rule(**data)


def make_event(**overrides) -> LogEvent:
    data = {
        "timestamp": datetime(2024, 10, 10, 2, 0, tzinfo=UTC),  # 10:00 Asia/Shanghai
        "host": "web01",
        "source_type": "nginx",
        "level": "error",
        "src_ip": "1.1.1.1",
        "user": "admin",
        "message": "alice failed login",
        "raw": "raw line",
        "status_code": 404,
    }
    data.update(overrides)
    return LogEvent(**data)


def evaluate(rule: Rule, event: LogEvent):
    engine = RuleEngine()
    engine.set_rules([rule])
    return engine.evaluate(event)


# ---------------------------------------------------------------- 基础匹配
def test_set_rules_keeps_only_enabled_rules():
    engine = RuleEngine()
    engine.set_rules(
        [
            make_rule(id="on", name="on"),
            make_rule(id="off", name="off", enabled=False),
        ]
    )

    assert [rule.id for rule in engine.rules] == ["on"]
    # 没有 all_of / any_of 的规则不应命中
    assert engine.evaluate(make_event()) == []


def test_equals_match():
    rule = make_rule(all_of=[RuleCondition(field="host", equals="web01")])

    assert len(evaluate(rule, make_event())) == 1
    assert evaluate(rule, make_event(host="web02")) == []


def test_contains_is_case_insensitive():
    rule = make_rule(all_of=[RuleCondition(field="user", contains="ADMIN")])

    assert len(evaluate(rule, make_event(user="admin"))) == 1
    assert len(evaluate(rule, make_event(user="SuperAdmin"))) == 1
    assert evaluate(rule, make_event(user="guest")) == []


def test_in_and_not_in_conditions():
    in_rule = make_rule(
        all_of=[RuleCondition(field="src_ip", in_=["1.1.1.1", "2.2.2.2"])]
    )
    not_in_rule = make_rule(all_of=[RuleCondition(field="src_ip", not_in=["10.0.0.1"])])

    assert len(evaluate(in_rule, make_event())) == 1
    assert evaluate(in_rule, make_event(src_ip="9.9.9.9")) == []
    assert len(evaluate(not_in_rule, make_event())) == 1
    assert evaluate(not_in_rule, make_event(src_ip="10.0.0.1")) == []


def test_numeric_gt_lt_conditions():
    rule = make_rule(
        all_of=[
            RuleCondition(field="status_code", gt=400),
            RuleCondition(field="status_code", lt=500),
        ]
    )

    assert len(evaluate(rule, make_event(status_code=404))) == 1
    assert evaluate(rule, make_event(status_code=500)) == []
    assert evaluate(rule, make_event(status_code=200)) == []


def test_any_of_matches_when_any_condition_holds():
    rule = make_rule(
        any_of=[
            RuleCondition(field="host", equals="web01"),
            RuleCondition(field="host", equals="web02"),
        ]
    )

    assert len(evaluate(rule, make_event(host="web02"))) == 1
    assert evaluate(rule, make_event(host="web03")) == []


def test_all_of_requires_every_condition():
    rule = make_rule(
        all_of=[
            RuleCondition(field="host", equals="web01"),
            RuleCondition(field="user", equals="admin"),
        ]
    )

    assert len(evaluate(rule, make_event())) == 1
    assert evaluate(rule, make_event(user="guest")) == []


def test_log_types_filtering():
    windows_rule = make_rule(
        log_types=["windows"], all_of=[RuleCondition(field="host", equals="web01")]
    )
    any_rule = make_rule(
        log_types=["any"], all_of=[RuleCondition(field="host", equals="web01")]
    )

    assert evaluate(windows_rule, make_event(source_type="nginx")) == []
    assert len(evaluate(windows_rule, make_event(source_type="windows"))) == 1
    assert len(evaluate(any_rule, make_event(source_type="syslog"))) == 1


def test_url_field_falls_back_to_path():
    rule = make_rule(all_of=[RuleCondition(field="url", equals="/index")])

    assert len(evaluate(rule, make_event(url=None, path="/index"))) == 1
    assert evaluate(rule, make_event(url="/other", path="/index")) == []


# ---------------------------------------------------------------- 时间窗
def test_time_window_inside_same_day():
    rule = make_rule(
        all_of=[RuleCondition(field="host", equals="web01")],
        time_window=TimeWindowConfig(start="08:00", end="20:00", mode="inside"),
    )

    assert len(evaluate(rule, make_event())) == 1  # 10:00 local
    assert evaluate(rule, make_event(timestamp=datetime(2024, 10, 10, 15, 0, tzinfo=UTC))) == []


def test_time_window_outside_same_day():
    rule = make_rule(
        all_of=[RuleCondition(field="host", equals="web01")],
        time_window=TimeWindowConfig(start="08:00", end="20:00", mode="outside"),
    )

    # 23:00 local
    assert len(
        evaluate(rule, make_event(timestamp=datetime(2024, 10, 10, 15, 0, tzinfo=UTC)))
    ) == 1
    assert evaluate(rule, make_event()) == []


def test_time_window_crossing_midnight():
    inside = make_rule(
        all_of=[RuleCondition(field="host", equals="web01")],
        time_window=TimeWindowConfig(start="22:00", end="06:00", mode="inside"),
    )

    # 23:00 local 在窗口内，10:00 不在
    assert len(
        evaluate(inside, make_event(timestamp=datetime(2024, 10, 10, 15, 0, tzinfo=UTC)))
    ) == 1
    assert evaluate(inside, make_event()) == []


def test_invalid_time_window_is_ignored():
    rule = make_rule(
        all_of=[RuleCondition(field="host", equals="web01")],
        time_window=TimeWindowConfig(start="not-a-time", end="20:00"),
    )

    # 配置非法时不应因此漏报
    assert len(evaluate(rule, make_event())) == 1


# ---------------------------------------------------------------- 命名分组
def test_regex_named_groups_are_extracted_as_groups():
    rule = make_rule(
        all_of=[RuleCondition(field="message", regex=r"(?P<who>[a-z]+) failed")],
        threshold=ThresholdConfig(count=2, window=60, group_by=["who"]),
    )

    hits = evaluate(rule, make_event(message="alice failed login"))

    assert len(hits) == 1
    hit = hits[0]
    assert hit.extracted == {"who": "alice"}
    assert hit.groups == {"who": "alice"}
    assert hit.group_key == "who=alice"


def test_regex_without_named_group_still_matches():
    rule = make_rule(all_of=[RuleCondition(field="message", regex=r"failed\s+login")])

    hits = evaluate(rule, make_event(message="alice failed login"))

    assert len(hits) == 1
    assert hits[0].extracted == {}


def test_invalid_regex_never_matches_and_does_not_crash():
    rule = make_rule(all_of=[RuleCondition(field="message", regex="([")])

    assert evaluate(rule, make_event()) == []


def test_regex_condition_with_missing_field_does_not_match():
    rule = make_rule(all_of=[RuleCondition(field="src_ip", regex=r"^10\.")])

    assert evaluate(rule, make_event(src_ip=None)) == []


def test_group_key_uses_multiple_group_by_fields():
    rule = make_rule(
        all_of=[RuleCondition(field="host", equals="web01")],
        threshold=ThresholdConfig(count=2, window=60, group_by=["src_ip", "host"]),
    )

    hits = evaluate(rule, make_event())

    assert hits[0].group_key == "src_ip=1.1.1.1|host=web01"
