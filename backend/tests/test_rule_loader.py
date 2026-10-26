"""app/engine/rule_loader.py：YAML 规则加载、在线覆盖与 mtime 热加载。"""
from __future__ import annotations

import json
import os
import textwrap
from pathlib import Path

from app.engine.rule_loader import RuleLoader, normalize_rule_dict
from app.models.schemas import ThresholdConfig


def write_text(path: Path, content: str) -> None:
    path.write_text(textwrap.dedent(content).lstrip(), encoding="utf-8")


ALPHA_YAML = """
rules:
  - id: r-alpha
    name: Alpha
    severity: low
    log_types: [nginx]
    all_of:
      - field: status_code
        equals: 404
  - id: r-alpha-2
    name: Alpha Two
    severity: medium
    all_of:
      - field: host
        equals: web01
"""

BETA_YAML = """
id: r-beta
name: Beta
severity: high
any_of:
  - field: src_ip
    in:
      - 1.1.1.1
      - 2.2.2.2
"""


def make_rules_dir(tmp_path: Path) -> Path:
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    write_text(rules_dir / "a.yml", ALPHA_YAML)
    write_text(rules_dir / "b.yaml", BETA_YAML)
    return rules_dir


# ---------------------------------------------------------------- 加载
def test_load_rules_and_skip_broken_file(tmp_path):
    rules_dir = make_rules_dir(tmp_path)
    write_text(rules_dir / "broken.yml", "rules: [unclosed\n  bad: : :\n")

    loader = RuleLoader(str(rules_dir))
    rules = loader.load()

    # 坏文件只跳过自己，不影响同目录其他规则
    assert [rule.id for rule in rules] == ["r-alpha", "r-alpha-2", "r-beta"]
    assert loader.rules == rules
    assert {rule.name for rule in rules} == {"Alpha", "Alpha Two", "Beta"}


def test_load_normalizes_in_keyword(tmp_path):
    rules_dir = make_rules_dir(tmp_path)
    loader = RuleLoader(str(rules_dir))
    rules = {rule.id: rule for rule in loader.load()}

    conditions = rules["r-beta"].any_of
    assert len(conditions) == 1
    assert conditions[0].in_ == ["1.1.1.1", "2.2.2.2"]
    assert conditions[0].field == "src_ip"


def test_load_missing_directory_returns_empty(tmp_path):
    loader = RuleLoader(str(tmp_path / "does-not-exist"))
    assert loader.load() == []


def test_normalize_rule_dict_rewrites_in_keyword():
    raw = {
        "id": "r",
        "name": "r",
        "all_of": [{"field": "src_ip", "in": ["1.1.1.1"]}],
    }

    normalized = normalize_rule_dict(raw)

    assert "in_" in normalized["all_of"][0]
    assert "in" not in normalized["all_of"][0]
    assert normalized["all_of"][0]["in_"] == ["1.1.1.1"]


# ---------------------------------------------------------------- 在线覆盖
def test_update_persists_overrides_and_takes_effect_on_reload(tmp_path):
    rules_dir = make_rules_dir(tmp_path)
    loader = RuleLoader(str(rules_dir))
    loader.load()

    updated = loader.update(
        "r-alpha",
        enabled=False,
        severity="critical",
        threshold=ThresholdConfig(count=9, window=60),
    )

    assert updated is not None
    assert updated.enabled is False
    assert updated.severity == "critical"
    assert updated.threshold == ThresholdConfig(count=9, window=60)

    overrides_path = rules_dir / "_overrides.json"
    assert overrides_path.exists()
    saved = json.loads(overrides_path.read_text(encoding="utf-8"))
    assert saved["r-alpha"]["enabled"] is False
    assert saved["r-alpha"]["severity"] == "critical"
    assert saved["r-alpha"]["threshold"]["count"] == 9

    # 新进程（新 loader）重新加载时覆盖值必须生效
    reloaded = RuleLoader(str(rules_dir))
    rules = {rule.id: rule for rule in reloaded.load()}
    assert rules["r-alpha"].enabled is False
    assert rules["r-alpha"].severity == "critical"
    assert rules["r-alpha"].threshold == ThresholdConfig(count=9, window=60)


def test_update_unknown_rule_returns_none(tmp_path):
    rules_dir = make_rules_dir(tmp_path)
    loader = RuleLoader(str(rules_dir))
    loader.load()

    assert loader.update("missing", enabled=False, severity=None, threshold=None) is None


def test_invalid_severity_override_is_ignored(tmp_path):
    rules_dir = make_rules_dir(tmp_path)
    overrides = {"r-alpha": {"severity": "bogus", "enabled": False}}
    (rules_dir / "_overrides.json").write_text(
        json.dumps(overrides), encoding="utf-8"
    )

    loader = RuleLoader(str(rules_dir))
    rules = {rule.id: rule for rule in loader.load()}

    # 非法等级被忽略，保留文件里的 low；enabled 仍生效
    assert rules["r-alpha"].severity == "low"
    assert rules["r-alpha"].enabled is False


# ---------------------------------------------------------------- 热加载
def test_reload_if_changed_uses_mtime_signature(tmp_path):
    rules_dir = make_rules_dir(tmp_path)
    loader = RuleLoader(str(rules_dir))

    # 首次调用：空签名 vs 现有文件 -> 有变化
    assert loader.reload_if_changed() is True
    assert len(loader.rules) == 3
    # mtime 没变，不应重复加载
    assert loader.reload_if_changed() is False

    path = rules_dir / "a.yml"
    stat = path.stat()
    os.utime(path, (stat.st_atime + 10, stat.st_mtime + 10))

    assert loader.reload_if_changed() is True


def test_reload_if_changed_retries_after_broken_files(tmp_path):
    rules_dir = make_rules_dir(tmp_path)
    loader = RuleLoader(str(rules_dir))
    loader.load()
    assert loader.reload_if_changed() is True

    # 两个规则文件同时写坏：加载为空，但签名不能提前推平，否则再也不会重试
    write_text(rules_dir / "a.yml", "rules: [broken\n")
    write_text(rules_dir / "b.yaml", "id: [broken\n")

    assert loader.reload_if_changed() is True
    assert loader.rules == []
    # 第二次仍然检测到变化并重试（签名在上一次空加载时没有推进）
    assert loader.reload_if_changed() is True
    # 签名已在本轮推进，之后再调用不再重复加载
    assert loader.reload_if_changed() is False
