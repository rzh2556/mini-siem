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


# ---------- 语义正确性回归（否定修饰符 / 数值比较 / 字段映射 / 关键字 / N of） ----------

from datetime import datetime, timezone  # noqa: E402

from app.engine.matcher import RuleEngine  # noqa: E402
from app.models.schemas import LogEvent  # noqa: E402


def _match(yml: str, **fields) -> bool:
    result = convert_sigma_content(yml)
    assert result.items[0].status == "ready", result.items[0].error
    engine = RuleEngine()
    engine.set_rules(result.rules)
    event = LogEvent(timestamp=datetime.now(timezone.utc), **fields)
    return bool(engine.evaluate(event))


def test_negated_contains_all_is_de_morgan_correct():
    """not (contains a AND contains b) 只排除同时包含两者的行，不能变成“不含任一”。"""
    yml = """
title: N
detection:
  sel: {EventID: 1}
  filter:
    CommandLine|contains|all: [baz, qux]
  condition: sel and not filter
"""
    assert _match(yml, raw="foo bar baz", command="foo bar baz", event_id=1) is True
    assert _match(yml, raw="foo bar qux", command="foo bar qux", event_id=1) is True
    assert _match(yml, raw="foo bar", command="foo bar", event_id=1) is True
    assert _match(yml, raw="foo baz qux", command="foo baz qux", event_id=1) is False


def test_negated_startswith_and_endswith_are_not_substring_approximations():
    start = """
title: S
detection:
  sel: {EventID: 1}
  filter: {CommandLine|startswith: foo}
  condition: sel and not filter
"""
    assert _match(start, raw="foo bar", command="foo bar", event_id=1) is False
    assert _match(start, raw="x foo bar", command="x foo bar", event_id=1) is True
    assert _match(start, raw="xfoo bar", command="xfoo bar", event_id=1) is True
    end = """
title: E
detection:
  sel: {EventID: 1}
  filter: {CommandLine|endswith: .exe}
  condition: sel and not filter
"""
    assert _match(end, raw="a.exe", command="a.exe", event_id=1) is False
    assert _match(end, raw="a.exe b", command="a.exe b", event_id=1) is True
    assert _match(end, raw="b.txt", command="b.txt", event_id=1) is True


def test_windash_matches_dash_and_slash_variants():
    yml = """
title: W
detection:
  sel: {CommandLine|windash|contains: -enc}
  condition: sel
"""
    assert _match(yml, raw="x", command="powershell -enc foo") is True
    assert _match(yml, raw="x", command="powershell /enc foo") is True
    assert _match(yml, raw="x", command="powershell enc foo") is False


def test_gte_lte_inclusive_and_strict_comparisons_distinct():
    gte = """
title: G
detection:
  sel: {status_code|gte: 400}
  condition: sel
"""
    assert _match(gte, raw="x", status_code=400) is True
    assert _match(gte, raw="x", status_code=404) is True
    assert _match(gte, raw="x", status_code=399) is False
    lte = """
title: L
detection:
  sel: {status_code|lte: 400}
  condition: sel
"""
    assert _match(lte, raw="x", status_code=400) is True
    assert _match(lte, raw="x", status_code=401) is False


def test_unknown_field_with_numeric_modifier_is_error_not_silent_never_match():
    yml = """
title: U
detection:
  sel: {TotallyUnknown|gt: 5}
  condition: sel
"""
    result = convert_sigma_content(yml)
    assert result.rules == []
    assert result.items[0].status == "error"
    assert "数值比较" in result.items[0].error


def test_internal_field_names_are_mapped_directly():
    yml = """
title: M
detection:
  sel:
    dst_ip: 10.0.0.5
    DestinationPort: 22
    status_code: 200
  condition: sel
"""
    event_fields = {"dst_ip": "10.0.0.5", "dst_port": 22, "status_code": 200}
    assert _match(yml, raw="x", **event_fields) is True
    fields = [c.field for c in convert_sigma_content(yml).rules[0].all_of]
    assert fields == ["dst_ip", "dst_port", "status_code"]


def test_null_value_reports_error_instead_of_silent_mismatch():
    yml = """
title: N
detection:
  sel: {EventID: 1}
  filter: {CommandLine: null}
  condition: sel and not filter
"""
    result = convert_sigma_content(yml)
    assert result.rules == []
    assert result.items[0].status == "error"
    assert "null" in result.items[0].error


def test_keywords_string_list_is_or_of_raw_contains():
    yml = """
title: K
detection:
  keywords:
    - evil.exe
    - appdata
  condition: keywords
"""
    result = convert_sigma_content(yml)
    assert result.items[0].status == "ready"
    assert len(result.rules) == 2
    assert [c.field for c in result.rules[0].all_of] == ["raw"]
    assert [c.contains for c in result.rules[0].all_of] == ["evil.exe"]
    assert _match(yml, raw="C:\\\\Temp\\\\evil.exe ran") is True
    assert _match(yml, raw="hello") is False


def test_n_of_them_expands_to_combinations():
    yml = """
title: TwoOf
detection:
  a: {EventID: 1}
  b: {EventID: 2}
  c: {EventID: 3}
  condition: 2 of them
"""
    result = convert_sigma_content(yml)
    assert result.items[0].status == "ready"
    assert len(result.rules) == 3
    assert _match(yml, raw="x", event_id=1, host="h", source_type="unknown") is False
    # 至少两个块满足：这里 event_id 只能取一个值，用不同字段构造更直观——改用组合数校验即可
    big = """
title: Big
detection:
  a: {EventID: 1}
  b: {EventID: 2}
  c: {EventID: 3}
  d: {EventID: 4}
  e: {EventID: 5}
  f: {EventID: 6}
  condition: 3 of them
"""
    assert convert_sigma_content(big).items[0].status == "error"
    assert "过于复杂" in convert_sigma_content(big).items[0].error


def test_negated_regex_uses_real_negation_not_substring():
    yml = """
title: R
detection:
  sel: {EventID: 1}
  filter: {CommandLine|re: "(?i)powershell.*-enc"}
  condition: sel and not filter
"""
    assert _match(yml, raw="x", command="PowerShell.exe -enc abc", event_id=1) is False
    assert _match(yml, raw="x", command="powershell.exe -NoProfile", event_id=1) is True
