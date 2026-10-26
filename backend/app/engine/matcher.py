"""规则匹配引擎：对归一化日志执行条件匹配，产出规则命中结果。"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

from app.config import settings
from app.engine.aggregator import DEFAULT_GROUP_FIELDS
from app.models.schemas import LogEvent, Rule, RuleCondition

logger = logging.getLogger(__name__)


def _resolve_local_tz(*tz_names: str):
    """获取本地时区对象，系统缺少时区数据库时退化为固定 UTC+8。"""
    for tz_name in tz_names:
        if not tz_name:
            continue
        try:
            return ZoneInfo(tz_name)
        except Exception:  # noqa: BLE001 - 精简镜像/Windows 可能缺少 tzdata
            logger.warning("时区 %s 不可用，尝试下一个候选时区", tz_name)
    return timezone(timedelta(hours=8))


# 事件时间窗与 naive 时间戳统一使用该时区（可用 LOCAL_TIMEZONE 覆盖），
# 避免“解析按 UTC、时段判断按上海”造成的时段规则反转。
LOCAL_TZ = _resolve_local_tz(getattr(settings, "local_timezone", ""), "Asia/Shanghai")


@dataclass
class RuleHit:
    """一次规则命中结果。"""

    rule: Rule
    event: LogEvent
    groups: dict[str, str] = field(default_factory=dict)  # 分组键值，如 {"src_ip": "1.2.3.4"}
    extracted: dict[str, str] = field(default_factory=dict)  # 正则命名分组提取的字段
    group_key: str = "default"  # 聚合分组键（只由规则声明的 group_by 字段决定）


# 正则安全阀。Python 的 re 没有超时机制，灾难性回溯（ReDoS）会把工作线程钉死，
# 而规则来源包含用户手写 YAML 与公开 Sigma 仓库，不能默认完全可信。
# 这里只做保守的静态拦截：超长表达式 + “量词套量词”这一最典型的爆炸形状
# （(a+)+、(.*)*、(\w+){10,} …）。宁可让极少数可疑规则失效并报错，也不允许
# 一条规则拖垮整条接收链路。
MAX_REGEX_CHARS = 512
_NESTED_QUANTIFIER_RE = re.compile(
    r"\((?:[^()\\]|\\.)*[*+}](?:[^()\\]|\\.)*\)\s*(?:[*+]|\{\d*,?\d*\})"
)


def regex_risk(pattern: str) -> str | None:
    """返回正则的安全风险说明；安全时返回 None。"""
    if len(pattern) > MAX_REGEX_CHARS:
        return f"表达式长度 {len(pattern)} 超过 {MAX_REGEX_CHARS} 字符上限"
    if _NESTED_QUANTIFIER_RE.search(pattern):
        return "存在量词嵌套（如 (a+)+），可能触发灾难性回溯"
    return None


class RuleEngine:
    """规则集合管理器，负责编译正则并执行匹配。"""

    def __init__(self) -> None:
        """初始化内部规则缓存。"""
        self._rules: list[Rule] = []
        self._regex_cache: dict[int, re.Pattern[str]] = {}

    def set_rules(self, rules: list[Rule]) -> None:
        """更新规则集合并预编译正则表达式。

        先构造新规则表与新缓存，最后一次赋值切换：规则热加载期间正在匹配的工作线程
        要么看到旧规则表，要么看到新规则表，不会读到“规则已换、缓存已清空”的半成品状态。
        """
        new_rules = [r for r in rules if r.enabled]
        new_cache: dict[tuple[int, int], re.Pattern[str]] = {}
        for idx, rule in enumerate(new_rules):
            for cond_idx, cond in enumerate(list(rule.all_of) + list(rule.any_of)):
                if cond.regex:
                    compiled = self._compile(cond.regex, rule.id)
                    if compiled is not None:
                        new_cache[(idx, cond_idx)] = compiled
        self._rules = new_rules
        self._regex_cache = new_cache
        logger.info("规则引擎就绪，启用规则 %s 条", len(self._rules))

    @staticmethod
    def _compile(pattern: str, rule_id: str) -> re.Pattern[str] | None:
        """编译正则表达式；非法或存在 ReDoS 风险时返回 None。"""
        risk = regex_risk(pattern)
        if risk:
            logger.error("规则 %s 的正则已被拒绝（%s）: %.120s", rule_id, risk, pattern)
            return None
        try:
            return re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            logger.error("规则 %s 正则非法: %s", rule_id, exc)
            return None

    @property
    def rules(self) -> list[Rule]:
        """返回当前启用中的规则列表。"""
        return list(self._rules)

    def evaluate(self, event: LogEvent) -> list[RuleHit]:
        """对单条日志执行全部规则匹配，返回命中列表。"""
        hits: list[RuleHit] = []
        for idx, rule in enumerate(self._rules):
            if not self._log_type_match(rule, event):
                continue
            hit = self._match_rule(idx, rule, event)
            if hit:
                hits.append(hit)
        return hits

    @staticmethod
    def _log_type_match(rule: Rule, event: LogEvent) -> bool:
        """校验日志类型是否符合规则声明的范围。"""
        if not rule.log_types or "any" in rule.log_types:
            return True
        return event.source_type in rule.log_types

    def _match_rule(self, idx: int, rule: Rule, event: LogEvent) -> RuleHit | None:
        """按 all_of / any_of / time_window 判断规则是否命中。"""
        if rule.time_window and not self._in_time_window(rule, event):
            return None

        extracted: dict[str, str] = {}
        if rule.all_of:
            for cond_idx, cond in enumerate(rule.all_of):
                if not self._match_condition(self._regex_cache.get((idx, cond_idx)), cond, event, extracted):
                    return None
        if rule.any_of:
            matched_any = False
            for offset, cond in enumerate(rule.any_of):
                cond_idx = len(rule.all_of) + offset
                if self._match_condition(self._regex_cache.get((idx, cond_idx)), cond, event, extracted):
                    matched_any = True
                    break
            if not matched_any:
                return None
        if not rule.all_of and not rule.any_of:
            return None

        groups = {key: str(value) for key, value in extracted.items() if value}
        group_key = _build_group_key(rule, event, extracted)
        return RuleHit(
            rule=rule, event=event, groups=groups, extracted=extracted, group_key=group_key
        )

    def _match_condition(
        self,
        regex: re.Pattern[str] | None,
        cond: RuleCondition,
        event: LogEvent,
        extracted: dict[str, str],
    ) -> bool:
        """执行单个条件判断：支持 regex / equals / contains / in / gt / lt。"""
        value = get_field_value(event, cond.field, extracted)

        if cond.regex:
            if regex is None or value is None:
                return False
            match = regex.search(str(value))
            if not match:
                return False
            if match.groupdict():
                extracted.update({k: v for k, v in match.groupdict().items() if v})
        if cond.equals is not None and str(value) != str(cond.equals):
            return False
        if cond.contains and (value is None or str(cond.contains).lower() not in str(value).lower()):
            return False
        if cond.not_contains and (value is not None and str(cond.not_contains).lower() in str(value).lower()):
            return False
        if cond.in_ is not None and str(value) not in [str(v) for v in cond.in_]:
            return False
        if cond.not_in is not None and str(value) in [str(v) for v in cond.not_in]:
            return False
        if cond.gt is not None and not _compare(value, cond.gt, "gt"):
            return False
        if cond.lt is not None and not _compare(value, cond.lt, "lt"):
            return False
        return True

    @staticmethod
    def _in_time_window(rule: Rule, event: LogEvent) -> bool:
        """判断事件时间是否落在规则声明的时间窗内/外。

        时间窗格式非法时返回 True（不因一条坏规则丢掉整批日志），并记录告警。
        """
        window = rule.time_window
        if window is None:
            return True
        try:
            start = time.fromisoformat(window.start)
            end = time.fromisoformat(window.end)
        except ValueError as exc:
            logger.error("规则 %s 的 time_window 格式非法（%s~%s）: %s", rule.id, window.start, window.end, exc)
            return True
        local_dt = event.timestamp.astimezone(LOCAL_TZ)
        current = local_dt.time()
        inside = start <= current <= end if start <= end else (current >= start or current <= end)
        return inside if window.mode == "inside" else not inside


def _build_group_key(rule: Rule, event: LogEvent, extracted: dict[str, str]) -> str:
    """构造聚合分组键。

    只使用规则 ``group_by`` 声明的字段（默认 src_ip），字段值直接从事件与正则
    提取结果中读取。正则命名分组不得参与分组键，否则用户名轮换的攻击会永远
    达不到阈值。
    """
    fields = (rule.threshold.group_by if rule.threshold else None) or DEFAULT_GROUP_FIELDS
    parts: list[str] = []
    for name in fields:
        value = get_field_value(event, name, extracted)
        if value is None or value == "":
            value = "-"
        parts.append(f"{name}={value}")
    return "|".join(parts) or "default"


def get_field_value(event: LogEvent, field_name: str, extracted: dict[str, str] | None = None) -> Any:
    """从事件或已提取字段中取值，支持 detail.xxx 形式的嵌套取值。"""
    if extracted and field_name in extracted:
        return extracted[field_name]
    value: Any = event
    for part in field_name.split("."):
        value = getattr(value, part, None) if not isinstance(value, dict) else value.get(part)
        if value is None:
            break
    if not value and field_name == "url":
        return event.url or event.path
    return value


def _compare(value: Any, threshold: float, op: str) -> bool:
    """数值比较辅助函数。"""
    try:
        num = float(value)
    except (TypeError, ValueError):
        return False
    return num > threshold if op == "gt" else num < threshold


_DESCRIPTION_FIELDS = (
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "user",
    "host",
    "url",
    "path",
    "method",
    "status_code",
    "user_agent",
    "event_id",
    "channel",
    "process",
    "command",
    "message",
    "level",
    "source_type",
)


class _PlaceholderValues(dict):
    """模板渲染用的字典：未知占位符回退成 "-"，避免整段描述退化成原始模板。"""

    def __missing__(self, key: str) -> str:
        return "-"


def format_description(rule: Rule, hit: RuleHit) -> str:
    """用命中事件的字段渲染规则描述模板。

    取值优先级：正则命名分组 / 分组键 > 事件字段。早先固定字段（src_ip、user 等）
    会覆盖正则抽出来的值，导致 `{user}` 之类占位符被渲染成 "-"；模板里出现
    事件对象上不存在的占位符（如 {user_agent}）时也直接抛 KeyError 并把原始
    模板吐给用户，这里一并修掉。
    """
    values: _PlaceholderValues = _PlaceholderValues()
    for field in _DESCRIPTION_FIELDS:
        value = getattr(hit.event, field, None)
        if value not in (None, ""):
            values[field] = value
    geo = hit.event.geo
    if geo is not None:
        for field in ("country", "city"):
            value = getattr(geo, field, None)
            if value:
                values[field] = value
    values.update({key: value for key, value in hit.groups.items() if value not in (None, "")})
    values.update(
        {key: value for key, value in hit.extracted.items() if value not in (None, "")}
    )
    values["count"] = rule.threshold.count if rule.threshold else 1
    template = rule.description or rule.name
    try:
        return template.format_map(values)
    except (KeyError, IndexError, ValueError):
        return template


def local_day_range(days: int = 1) -> tuple[datetime, datetime]:
    """返回本地时区下最近 N 天的起止时间（UTC）。"""
    now = datetime.now(LOCAL_TZ)
    start = (now - timedelta(days=days)).replace(hour=0, minute=0, second=0, microsecond=0)
    return start.astimezone(timezone.utc), now.astimezone(timezone.utc)
