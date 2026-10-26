"""app/engine/sigma.py：Sigma YAML -> 内部 Rule 的转换、OR 拆分与复杂度防护。"""
from __future__ import annotations

import re
import time

from app.engine.sigma import convert_sigma_content


NORMAL_RULE = """
title: Suspicious Logon
id: 12345678-1234-1234-1234-123456789abc
level: high
logsource:
  product: windows
detection:
  selection:
    EventID: 4625
    TargetUserName|contains: admin
  filter:
    IpAddress: 10.0.0.1
  condition: selection and not filter
"""

OR_RULE = """
title: Or Rule
id: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
detection:
  sel_a:
    EventID: 1
  sel_b:
    EventID: 2
  condition: sel_a or sel_b
"""

THREE_WAY_OR_RULE = """
title: Three
id: 11111111-2222-3333-4444-555555555555
logsource:
  product: linux
level: informational
detection:
  a:
    EventID: 1
  b:
    EventID: 2
  c:
    EventID: 3
  condition: a or b or c
"""


def test_simple_rule_conversion():
    result = convert_sigma_content(NORMAL_RULE)

    assert len(result.rules) == 1
    rule = result.rules[0]
    assert rule.id == "sigma-123456781234"
    assert rule.name == "Suspicious Logon"
    assert rule.severity == "high"
    assert rule.log_types == ["windows"]
    assert rule.enabled is True

    # all_of 由 selection + not filter 逐项翻译而来
    conditions = {c.field: c for c in rule.all_of}
    assert conditions["event_id"].equals == 4625
    assert conditions["user"].contains == "admin"
    assert conditions["src_ip"].not_in == ["10.0.0.1"]

    item = result.items[0]
    assert item.status == "ready"
    assert item.error == ""
    assert item.rule_ids == ["sigma-123456781234"]
    # 排除条件只能近似翻译，应当给出提示
    assert any("排除" in warning for warning in item.warnings)


def test_condition_with_or_splits_into_multiple_rules():
    result = convert_sigma_content(OR_RULE)

    assert len(result.rules) == 2
    assert [r.id for r in result.rules] == [
        "sigma-aaaaaaaabbbb-1",
        "sigma-aaaaaaaabbbb-2",
    ]
    assert [r.name for r in result.rules] == ["Or Rule（1/2）", "Or Rule（2/2）"]
    # 每条拆分后的规则各保留一个 OR 分支
    assert result.rules[0].all_of[0].equals == 1
    assert result.rules[1].all_of[0].equals == 2

    item = result.items[0]
    assert item.status == "ready"
    assert item.rule_ids == ["sigma-aaaaaaaabbbb-1", "sigma-aaaaaaaabbbb-2"]
    assert any("拆分为 2 条" in warning for warning in item.warnings)


def test_three_way_or_splits_into_three_rules():
    result = convert_sigma_content(THREE_WAY_OR_RULE)

    assert [r.id for r in result.rules] == [
        "sigma-111111112222-1",
        "sigma-111111112222-2",
        "sigma-111111112222-3",
    ]
    assert [r.name for r in result.rules] == [
        "Three（1/3）",
        "Three（2/3）",
        "Three（3/3）",
    ]
    # informational -> low
    assert all(r.severity == "low" for r in result.rules)
    # linux logsource 覆盖常见认证日志类型
    assert result.rules[0].log_types == ["linux", "syslog", "ssh"]


def test_complex_condition_is_rejected_within_one_second():
    # 14 个 (sN or sN+1) 组合，若真的展开是 2**14 = 16384 条
    blocks = "\n".join(f"  s{i}:\n    EventID: {i}" for i in range(28))
    condition = " and ".join(f"(s{i} or s{i + 1})" for i in range(0, 28, 2))
    content = f"title: Boom\ndetection:\n{blocks}\n  condition: {condition}\n"

    started = time.perf_counter()
    result = convert_sigma_content(content)
    elapsed = time.perf_counter() - started

    assert elapsed < 1.0, f"复杂度防护未在 1 秒内返回，实际耗时 {elapsed:.3f}s"
    assert result.rules == []
    item = result.items[0]
    assert item.status == "error"
    assert "过于复杂" in item.error
    assert "上限 16" in item.error

    # 报错里的展开数量应是提前预判出的较小值，而不是 16384
    match = re.search(r"达 (\d+) 条", item.error)
    assert match is not None
    assert int(match.group(1)) < 16384


def test_unsupported_modifier_returns_error():
    content = """
title: Cidr
detection:
  sel:
    src_ip|cidr: 10.0.0.0/8
  condition: sel
"""
    result = convert_sigma_content(content)

    assert result.rules == []
    assert result.items[0].status == "error"
    assert "cidr" in result.items[0].error
    assert "暂不支持" in result.items[0].error


def test_aggregate_condition_returns_error():
    content = """
title: Agg
detection:
  sel:
    EventID: 1
  condition: sel | count() > 5
"""
    result = convert_sigma_content(content)

    assert result.rules == []
    assert result.items[0].status == "error"
    assert "聚合" in result.items[0].error


def test_unknown_field_falls_back_to_raw_match():
    content = """
title: Unknown Field
detection:
  sel:
    TotallyUnknown: x
  condition: sel
"""
    result = convert_sigma_content(content)

    assert len(result.rules) == 1
    condition = result.rules[0].all_of[0]
    assert condition.field == "raw"
    assert condition.equals == "x"
    assert any("未识别字段" in warning for warning in result.items[0].warnings)


def test_multi_document_yaml_supported():
    content = """
title: M1
detection:
  a: {EventID: 1}
  condition: a
---
title: M2
detection:
  b: {EventID: 2}
  condition: b
"""
    result = convert_sigma_content(content)

    assert [item.title for item in result.items] == ["M1", "M2"]
    assert [rule.name for rule in result.rules] == ["M1", "M2"]
