"""告警聚合、去重与降噪：白名单/内网源抑制、等级过滤、冷却窗口合并与阈值计数。"""
from __future__ import annotations

import logging
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any

from app.config import settings
from app.engine import risk as risk_model
from app.models.constants import SEVERITY_ORDER
from app.models.schemas import Alert, AlertSample, Rule
from app.storage import StorageBackend
from app.utils.net import is_internal_ip
from app.utils.side_channel import side_channel

logger = logging.getLogger(__name__)

DEFAULT_GROUP_FIELDS = ["src_ip"]


class ThresholdCounter:

    def __init__(self) -> None:
        """初始化降噪参数与冷却状态；asset_lookup 为 None 时按未登记资产（中性权重）评分。"""
        self._buckets: dict[tuple[str, str], deque[datetime]] = defaultdict(deque)

    def add(self, rule_id: str, group_key: str, ts: datetime, window: int) -> int:
        # 先统一时区再算 cutoff：否则第一次存入 aware、第二次传入 naive 时
        # `bucket[0] < cutoff` 会抛 TypeError（naive 与 aware 不可比较）。
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        key = (rule_id, group_key)
        bucket = self._buckets[key]
        cutoff = ts - timedelta(seconds=window)
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        bucket.append(ts)
        return len(bucket)

    def reset(self, rule_id: str, group_key: str) -> None:
        """清空内存冷却状态（告警被整体删除后必须调用，否则增量更新会失败并丢弃事件）。"""
        self._buckets.pop((rule_id, group_key), None)

    def prune(self, older_than: datetime) -> None:
        if older_than.tzinfo is None:
            older_than = older_than.replace(tzinfo=timezone.utc)
        for key in list(self._buckets.keys()):
            bucket = self._buckets[key]
            while bucket and bucket[0] < older_than:
                bucket.popleft()
            if not bucket:
                self._buckets.pop(key, None)


class AlertAggregator:

    def __init__(
        self,
        cooldown: int,
        whitelist: set[str],
        ignore_internal: bool,
        min_severity: str,
        risk_params: "risk_model.RiskParams | None" = None,
        asset_lookup: Any = None,
    ) -> None:
        self.cooldown = cooldown
        self.whitelist = whitelist
        self.ignore_internal = ignore_internal
        self.min_severity = min_severity
        self.risk_params = risk_params or risk_model.RiskParams.from_settings(settings)
        self.asset_lookup = asset_lookup
        self._active: dict[tuple[str, str], dict[str, Any]] = {}


    def should_suppress(self, rule: Rule, event_src_ip: str | None) -> bool:
        if SEVERITY_ORDER.get(rule.severity, 2) < SEVERITY_ORDER.get(self.min_severity, 1):
            return True
        if not event_src_ip:
            return False
        if event_src_ip in self.whitelist or event_src_ip in set(rule.suppression.ignore_ips):
            return True
        if (self.ignore_internal or rule.suppression.ignore_internal) and is_internal_ip(event_src_ip):
            return True
        return False

    def cooldown_for(self, rule: Rule) -> int:
        return rule.suppression.cooldown or self.cooldown


    @staticmethod
    def build_group_key(rule: Rule, groups: dict[str, str]) -> str:
        """构造分组键（仅按 group_by 声明字段）；规则引擎命中时已计算 RuleHit.group_key。"""
        fields = (rule.threshold.group_by if rule.threshold else None) or DEFAULT_GROUP_FIELDS
        parts = [f"{f}={groups.get(f, '-')}" for f in fields]
        return "|".join(parts) or "default"

    def active_alert_id(self, rule_id: str, group_key: str, now: datetime) -> str | None:
        item = self._active.get((rule_id, group_key))
        if not item:
            return None
        if item["expire"] < now:
            self._active.pop((rule_id, group_key), None)
            return None
        return item["id"]

    async def open_or_update(
        self,
        storage: StorageBackend,
        rule: Rule,
        group_key: str,
        fields: dict[str, Any],
        description: str,
        sample: AlertSample,
        timestamp: datetime,
        geo: dict[str, Any] | None,
        observed_at: datetime | None = None,
        intel_weight: float = 1.0,
        intel: dict[str, Any] | None = None,
    ) -> tuple[str, bool]:
        """创建新告警或合并进冷却窗口内已有告警；事件时间用于展示与 first/last_seen，处理时刻 observed_at 用于冷却判定。"""
        event_time = timestamp if timestamp.tzinfo else timestamp.replace(tzinfo=timezone.utc)
        now = observed_at or datetime.now(timezone.utc)
        existing = self.active_alert_id(rule.id, group_key, now)
        cooldown = self.cooldown_for(rule)
        importance = self._asset_importance(fields.get("host"))

        if existing:
            entry = self._active.get((rule.id, group_key)) or {"id": existing}
            await storage.increment_alert(
                existing, count=1, last_seen=event_time, sample=sample.model_dump(mode="json")
            )
            weight = max(float(entry.get("intel_weight", 1.0)), float(intel_weight or 1.0))
            await self._refresh_risk(
                storage, existing, rule, importance, event_time, group_key, weight
            )
            entry["id"] = existing
            entry["expire"] = now + timedelta(seconds=cooldown)
            entry["intel_weight"] = weight
            self._active[(rule.id, group_key)] = entry
            return existing, False

        risk_score, risk_level = risk_model.score(
            self.risk_params,
            severity=rule.severity,
            importance=importance,
            event_time=event_time,
            count=1,
        )
        if intel_weight and intel_weight != 1.0:
            risk_score = round(risk_score * float(intel_weight), 2)
            risk_level = risk_model.level_for(risk_score)
        alert = Alert(
            rule_id=rule.id,
            rule_name=rule.name,
            severity=rule.severity,
            status="open",
            first_seen=event_time,
            last_seen=event_time,
            count=1,
            group_key=group_key,
            src_ip=fields.get("src_ip"),
            dst_ip=fields.get("dst_ip"),
            host=fields.get("host"),
            user=fields.get("user"),
            description=description,
            tags=list(rule.tags),
            samples=[sample],
            geo=geo,  # type: ignore[arg-type]
            risk_score=risk_score,
            risk_level=risk_level,  # type: ignore[arg-type]
            asset_importance=importance,
            intel_hits=[intel] if intel else [],
        )
        alert_id = await storage.index_alert(alert.model_dump(mode="json", exclude={"id"}))
        self._active[(rule.id, group_key)] = {
            "id": alert_id,
            "expire": now + timedelta(seconds=cooldown),
            "risk": risk_score,
            "count": 1,
            "intel_weight": intel_weight,
        }
        return alert_id, True


    def _asset_importance(self, hostname: str | None) -> int:
        if not hostname or self.asset_lookup is None:
            return 0
        getter = getattr(self.asset_lookup, "importance_of", None)
        if getter is None:
            return 0
        try:
            return int(getter(hostname) or 0)
        except Exception as exc:  # noqa: BLE001 - 资产查询失败不应影响告警落库
            logger.warning("读取资产重要性失败（%s）：%s", hostname, exc)
            return 0

    async def _refresh_risk(
        self,
        storage: StorageBackend,
        alert_id: str,
        rule: Rule,
        importance: int,
        event_time: datetime,
        group_key: str,
        intel_weight: float = 1.0,
    ) -> None:
        """告警合并后重算风险分并回写（次数取自内存 count，与存储层累加值一致）。"""
        key = (rule.id, group_key)
        item = self._active.get(key) or {}
        count = int(item.get("count", 1)) + 1
        previous = float(item.get("risk", 0.0))
        value, level = risk_model.score(
            self.risk_params,
            severity=rule.severity,
            importance=importance,
            event_time=event_time,
            count=count,
        )
        if intel_weight and intel_weight != 1.0:
            value = round(value * float(intel_weight), 2)
            level = risk_model.level_for(value)
        item["count"] = count
        if value > previous:
            with side_channel("风险分回写", level=logging.DEBUG):
                await storage.update_alert(alert_id, {"risk_score": value, "risk_level": level})
            item["risk"] = value
        self._active[key] = item

    def last_risk(self, rule_id: str, group_key: str) -> tuple[float, str]:
        """取某分组当前的风险分与等级；无记录时返回 (0.0, "low")。"""
        item = self._active.get((rule_id, group_key)) or {}
        value = float(item.get("risk", 0.0))
        return value, risk_model.level_for(value)

    def prune(self) -> None:
        now = datetime.now(timezone.utc)
        for key in [k for k, v in self._active.items() if v["expire"] < now]:
            self._active.pop(key, None)

    def reset(self) -> None:
        """清空内存中的冷却状态（告警被整体删除后必须调用）。

        冷却表里存的是「已有告警的 ID」。告警被清空后若继续沿用这些 ID，
        :meth:`~AlertAggregator.open_or_update` 会对已不存在的告警做增量更新，
        增量失败后事件被丢弃，导致清空告警后一段时间内该规则「不再告警」。
        """
        self._active.clear()
