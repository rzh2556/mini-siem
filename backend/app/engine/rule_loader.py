"""规则加载器：从 YAML 文件加载检测规则，支持热加载与在线开关。"""
from __future__ import annotations

import contextlib
import json
import logging
import os
import tempfile
import threading
from pathlib import Path
from typing import Any

import yaml

from app.models.schemas import Rule, RuleCondition, Severity, ThresholdConfig
from app.models.constants import SEVERITY_SET

logger = logging.getLogger(__name__)

OVERRIDE_FILE = "_overrides.json"
# 后台新增/编辑的自定义规则统一保存在该文件，与内置规则文件隔离
MANAGED_FILE = "custom_managed.yml"
# 合法等级集合（与模型 Literal 保持单一来源，见 app.models.constants）
SEVERITY_VALUES = SEVERITY_SET


def _atomic_write_text(path: Path, content: str) -> None:
    """原子写文本：先写同目录临时文件再 replace，避免写到一半把规则文件截断。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


class RuleLoader:
    """负责扫描规则目录、解析 YAML 并维护运行期覆盖配置。"""

    def __init__(self, rules_dir: str) -> None:
        """记录规则目录并加载已保存的覆盖配置。"""
        self.rules_dir = Path(rules_dir)
        self.rules: list[Rule] = []
        self.overrides: dict[str, dict[str, Any]] = self._load_overrides()
        # 后台管理的自定义规则 ID 集合，由自定义规则文件内容填充
        self.managed_ids: set[str] = set()
        self._signature: dict[str, float] = {}
        # 规则文件与覆盖配置的写入锁：避免多请求并发写导致文件内容互相覆盖
        self._write_lock = threading.RLock()

    # ---------------- 加载 ----------------

    def _load_overrides(self) -> dict[str, dict[str, Any]]:
        """读取持久化的规则覆盖配置（开关/等级/阈值）。"""
        path = self.rules_dir / OVERRIDE_FILE
        if not path.exists():
            return {}
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            logger.warning("规则覆盖配置解析失败，已忽略: %s", path)
            return {}

    def _save_overrides(self) -> None:
        """把覆盖配置写回磁盘，保证重启后依然生效（原子写 + 加锁）。"""
        path = self.rules_dir / OVERRIDE_FILE
        payload = json.dumps(self.overrides, ensure_ascii=False, indent=2)
        with self._write_lock:
            _atomic_write_text(path, payload)

    def load(self) -> list[Rule]:
        """重新扫描目录并加载全部规则，返回规则列表。

        单个文件解析失败只影响该文件，其余文件照常生效（不会拖垮整个规则集）。
        """
        rules: list[Rule] = []
        if not self.rules_dir.exists():
            logger.warning("规则目录不存在: %s", self.rules_dir)
            return rules

        self.managed_ids = set(self._read_managed_ids())
        for path in sorted(self.rules_dir.glob("*.y*ml")):
            for raw in self._read_rule_file(path):
                try:
                    rule = self._build_rule(raw, path)
                except Exception as exc:  # noqa: BLE001 - 单条规则异常不影响其他规则
                    logger.error("规则构建失败，已跳过 %s: %s", path.name, exc)
                    continue
                if rule:
                    rules.append(rule)

        self.rules = rules
        logger.info("已加载 %s 条检测规则", len(rules))
        return rules

    def _read_rule_file(self, path: Path) -> list[dict[str, Any]]:
        """读取单个规则文件，支持一个文件包含多条规则。"""
        try:
            content = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (yaml.YAMLError, OSError) as exc:
            logger.error("规则文件解析失败 %s: %s", path.name, exc)
            return []
        if isinstance(content, dict) and "rules" in content:
            raw_rules = content["rules"]
            if not isinstance(raw_rules, list):
                logger.error("规则文件 %s 的 rules 字段不是列表，已跳过该文件", path.name)
                return []
            return raw_rules
        if isinstance(content, dict):
            return [content]
        if isinstance(content, list):
            return content
        if content is not None:
            logger.error("规则文件 %s 顶层结构无法识别（%s），已跳过", path.name, type(content).__name__)
        return []

    def _build_rule(self, raw: dict[str, Any], path: Path) -> Rule | None:
        """把 YAML 字典转换为 Rule 对象，并应用覆盖配置。"""
        if not isinstance(raw, dict) or "id" not in raw:
            logger.warning("跳过无效规则（缺少 id）: %s", path.name)
            return None
        try:
            rule = Rule(**normalize_rule_dict(raw))
        except Exception as exc:  # 单条规则异常不影响其他规则加载
            logger.error("规则 %s 校验失败: %s", raw.get("id"), exc)
            return None

        override = self.overrides.get(rule.id)
        if override:
            if "enabled" in override:
                rule.enabled = bool(override["enabled"])
            # severity 必须落在枚举内，否则聚合器会按“未知等级”处理（既不排序也无法筛选）
            if override.get("severity") in SEVERITY_VALUES:
                rule.severity = override["severity"]
            elif override.get("severity"):
                logger.warning(
                    "规则 %s 的覆盖等级 %r 非法，已忽略", rule.id, override["severity"]
                )
            if override.get("threshold"):
                try:
                    rule.threshold = ThresholdConfig(**override["threshold"])
                except Exception as exc:  # noqa: BLE001 - 覆盖配置损坏时退回规则文件定义
                    logger.warning("规则 %s 的覆盖阈值非法，已忽略: %s", rule.id, exc)
        return rule

    # ---------------- 运行期调整 ----------------

    def update(self, rule_id: str, enabled: bool | None, severity: Severity | None,
               threshold: ThresholdConfig | None) -> Rule | None:
        """在线调整规则（开关/等级/阈值）并持久化，返回更新后的规则。"""
        target = next((r for r in self.rules if r.id == rule_id), None)
        if target is None:
            return None
        override = self.overrides.setdefault(rule_id, {})
        if enabled is not None:
            target.enabled = enabled
            override["enabled"] = enabled
        if severity is not None:
            target.severity = severity
            override["severity"] = severity
        if threshold is not None:
            target.threshold = threshold
            override["threshold"] = threshold.model_dump()
        self._save_overrides()
        return target

    def reload_if_changed(self) -> bool:
        """检查规则目录是否有变化，有则重新加载（供后台定时任务调用）。

        ``_signature`` 只在**加载成功之后**更新：否则一次解析失败会把签名提前
        推平，之后 mtime 不再变化就永远不会重试（坏文件会一直停掉热加载）。
        """
        current: dict[str, float] = {}
        for path in sorted(Path(self.rules_dir).glob("*.y*ml")):
            if path.name.startswith("_"):
                continue
            try:
                current[path.name] = path.stat().st_mtime
            except OSError:  # 文件刚好被删除/替换时忽略本轮
                continue
        if current == self._signature:
            return False
        previous_count = len(self.rules)
        self.load()
        if not self.rules and previous_count:
            # 加载结果为空但此前有规则，多半是文件写坏了：不推进签名，下一轮继续重试
            logger.error("规则热加载结果为空（此前 %s 条），保留旧签名以便重试", previous_count)
            return True
        self._signature = current
        return True

    # ---------------- 后台自定义规则 ----------------

    def _managed_path(self) -> Path:
        """返回后台自定义规则文件路径。"""
        return self.rules_dir / MANAGED_FILE

    def _read_managed_dicts(self) -> list[dict[str, Any]]:
        """读取自定义规则文件中的原始规则字典列表。"""
        path = self._managed_path()
        if not path.exists():
            return []
        return self._read_rule_file(path)

    def _read_managed_ids(self) -> list[str]:
        """读取自定义规则文件中全部规则 ID。"""
        return [str(item.get("id")) for item in self._read_managed_dicts() if item.get("id")]

    def is_managed(self, rule_id: str) -> bool:
        """判断规则是否为后台新增/管理的自定义规则。"""
        return rule_id in self.managed_ids

    def _write_managed(self, rules_data: list[dict[str, Any]]) -> None:
        """把自定义规则列表写回 YAML 文件（原子写 + 加锁）。"""
        self.rules_dir.mkdir(parents=True, exist_ok=True)
        content = yaml.safe_dump(
            {"rules": rules_data}, allow_unicode=True, sort_keys=False, default_flow_style=False
        )
        with self._write_lock:
            _atomic_write_text(self._managed_path(), content)

    def _drop_override(self, rule_id: str) -> None:
        """删除某条规则的运行期覆盖配置（自定义规则以文件内容为准）。"""
        if rule_id in self.overrides:
            self.overrides.pop(rule_id)
            self._save_overrides()

    def upsert_managed(self, rule: Rule) -> Rule:
        """新增或更新一条自定义规则并立即重新加载，返回生效后的规则对象。"""
        with self._write_lock:
            rules_data = self._read_managed_dicts()
            # enabled_source 为运行期字段，不应写入 YAML
            payload = rule.model_dump(by_alias=True, exclude={"enabled_source"})
            replaced = False
            for index, item in enumerate(rules_data):
                if item.get("id") == rule.id:
                    rules_data[index] = payload
                    replaced = True
                    break
            if not replaced:
                rules_data.append(payload)
            self._write_managed(rules_data)
            self._drop_override(rule.id)
            self.load()
        target = next((r for r in self.rules if r.id == rule.id), None)
        if target is None:  # 理论上不会发生，刚写入就应能加载到
            raise ValueError(f"规则 {rule.id} 写入后加载失败")
        return target

    def delete_managed(self, rule_id: str) -> bool:
        """删除一条自定义规则，返回是否实际删除。"""
        with self._write_lock:
            rules_data = self._read_managed_dicts()
            remaining = [item for item in rules_data if item.get("id") != rule_id]
            if len(remaining) == len(rules_data):
                return False
            self._write_managed(remaining)
            self._drop_override(rule_id)
            self.load()
        return True

    def upsert_managed_batch(self, rules: list[Rule]) -> None:
        """按 ID 批量新增/更新自定义规则，仅写盘并重载一次。

        同时清理已被本次导入覆盖的旧拆分规则：否则 Sigma 规则的 DNF 拆分项
        缩减后会留下不再更新的旧规则，造成重复告警。
        """
        with self._write_lock:
            rules_data = self._read_managed_dicts()
            index_by_id = {item.get("id"): index for index, item in enumerate(rules_data)}
            for rule in rules:
                payload = rule.model_dump(by_alias=True, exclude={"enabled_source"})
                if rule.id in index_by_id:
                    rules_data[index_by_id[rule.id]] = payload
                else:
                    index_by_id[rule.id] = len(rules_data)
                    rules_data.append(payload)
            # 覆盖更新后以文件内容为准，统一清理这些规则的运行期覆盖配置
            for rule in rules:
                self._drop_override(rule.id)
            self._write_managed(rules_data)
            self.load()


def normalize_rule_dict(raw: dict[str, Any]) -> dict[str, Any]:
    """把 YAML 中 `in` 等 Python 关键字字段转换为模型字段名。"""
    data = dict(raw)

    def convert_conditions(conditions: Any) -> list[dict[str, Any]]:
        """递归转换条件列表中的 in 字段。"""
        result: list[dict[str, Any]] = []
        for cond in conditions or []:
            if not isinstance(cond, dict):
                continue
            item = dict(cond)
            if "in" in item:
                item["in_"] = item.pop("in")
            result.append(item)
        return result

    if "all_of" in data:
        data["all_of"] = convert_conditions(data["all_of"])
    if "any_of" in data:
        data["any_of"] = convert_conditions(data["any_of"])
    return data


def rule_to_dict(rule: Rule) -> dict[str, Any]:
    """把规则对象转成可序列化的字典（供 API 返回）。"""
    return rule.model_dump(by_alias=True)


__all__ = ["RuleLoader", "rule_to_dict", "RuleCondition"]
