"""告警聚合、去重与降噪模块。

降噪策略：
1. 白名单 / 内网源抑制：命中全局白名单或规则白名单的源 IP 不产生告警；
2. 等级过滤：低于 MIN_ALERT_SEVERITY 的告警直接丢弃；
3. 冷却窗口合并：同一规则 + 同一分组在冷却窗口内只保留一条告警，命中次数累加（去重聚合）；
4. 阈值计数：频率类规则在滑动窗口内计数，达到阈值才告警，避免单条噪音刷屏。
"""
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
    """滑动窗口计数器：按 (规则, 分组) 统计窗口内命中次数。"""

    def __init__(self) -> None:
        """初始化计数状态容器。"""
        self._buckets: dict[tuple[str, str], deque[datetime]] = defaultdict(deque)

    def add(self, rule_id: str, group_key: str, ts: datetime, window: int) -> int:
        """记录一次命中并返回窗口内累计次数（自动淘汰过期记录）。"""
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
        """达到阈值告警后清空计数，避免同一次攻击反复触发。"""
        self._buckets.pop((rule_id, group_key), None)

    def prune(self, older_than: datetime) -> None:
        """清理长期无活动的计数桶，防止内存增长。"""
        if older_than.tzinfo is None:
            older_than = older_than.replace(tzinfo=timezone.utc)
        for key in list(self._buckets.keys()):
            bucket = self._buckets[key]
            while bucket and bucket[0] < older_than:
                bucket.popleft()
            if not bucket:
                self._buckets.pop(key, None)


class AlertAggregator:
    """告警聚合器：负责抑制判断、冷却合并与告警落库。"""

    def __init__(
        self,
        cooldown: int,
        whitelist: set[str],
        ignore_internal: bool,
        min_severity: str,
        risk_params: "risk_model.RiskParams | None" = None,
        asset_lookup: Any = None,
    ) -> None:
        """初始化降噪参数与内存中的冷却状态。

        ``asset_lookup`` 是资产库对象（``AssetStore``），用于取资产重要性参与风险评分；
        为 None 时所有主机按「未登记资产」处理（权重中性）。
        """
        self.cooldown = cooldown
        self.whitelist = whitelist
        self.ignore_internal = ignore_internal
        self.min_severity = min_severity
        # 风险评分参数与资产重要性来源（后台改权重后热更新 risk_params）
        self.risk_params = risk_params or risk_model.RiskParams.from_settings(settings)
        self.asset_lookup = asset_lookup
        # (rule_id, group_key) -> {"id": 告警ID, "expire": 过期时间, "risk": 风险分}
        self._active: dict[tuple[str, str], dict[str, Any]] = {}

    # ---------------- 抑制判断 ----------------

    def should_suppress(self, rule: Rule, event_src_ip: str | None) -> bool:
        """判断该事件是否应被抑制（白名单、内网、等级不足）。"""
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
        """返回规则生效的冷却秒数。"""
        return rule.suppression.cooldown or self.cooldown

    # ---------------- 聚合 ----------------

    @staticmethod
    def build_group_key(rule: Rule, groups: dict[str, str]) -> str:
        """构造分组键（仅按 group_by 声明字段）。

        保留此方法供外部调用；规则引擎命中时已用 ``RuleHit.group_key`` 计算好，
        不再把正则提取出的额外字段拼进分组键。
        """
        fields = (rule.threshold.group_by if rule.threshold else None) or DEFAULT_GROUP_FIELDS
        parts = [f"{f}={groups.get(f, '-')}" for f in fields]
        return "|".join(parts) or "default"

    def active_alert_id(self, rule_id: str, group_key: str, now: datetime) -> str | None:
        """查询冷却窗口内是否已有同组告警，有则返回其 ID（供聚合合并使用）。"""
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
        """创建新告警或合并到冷却窗口内的已有告警，返回 (告警ID, 是否新建)。

        两种时间语义必须分开：
        - ``timestamp``（事件时间）用于告警的 first_seen/last_seen 与展示，跨批次补传也正确；
        - ``observed_at``（处理时刻）用于冷却判定与过期续期，决定"多久之前刚告警过"。

        若用事件时间做冷却，攻击者只要把日志时间戳写成未来，就能让该分组永久处于冷却
        窗口内（真实攻击被静默丢弃）；写成很久以前则冷却立即失效、告警刷屏。
        """
        event_time = timestamp if timestamp.tzinfo else timestamp.replace(tzinfo=timezone.utc)
        now = observed_at or datetime.now(timezone.utc)
        existing = self.active_alert_id(rule.id, group_key, now)
        cooldown = self.cooldown_for(rule)
        # 资产重要性只查一次：合并路径下也要用它重算风险分
        importance = self._asset_importance(fields.get("host"))

        if existing:
            entry = self._active.get((rule.id, group_key)) or {"id": existing}
            await storage.increment_alert(
                existing, count=1, last_seen=event_time, sample=sample.model_dump(mode="json")
            )
            # 情报加成在合并后也要保留：取历史与本次中较大的系数
            weight = max(float(entry.get("intel_weight", 1.0)), float(intel_weight or 1.0))
            await self._refresh_risk(
                storage, existing, rule, importance, event_time, group_key, weight
            )
            # 保留 count / risk / intel_weight 等内存字段，只刷新 id 与过期时间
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
        # 威胁情报加成：已知恶意 IP / URL 命中时提升风险分（系数来自情报的威胁类型）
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

    # ---------------- 风险评分 ----------------

    def _asset_importance(self, hostname: str | None) -> int:
        """取主机在资产库里的重要性；未登记或查询失败都返回 0（按中性权重计算）。"""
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
        """告警合并后重算风险分并回写（次数增加会让分数上升）。

        次数取自内存里维护的 ``count``（首次建告警时为 1，每次合并 +1），
        与存储层的累加值保持一致，因此不需要额外读库。
        """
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
        # 与新建告警时口径一致：命中情报的告警风险分要乘上情报系数，合并重算不能把它丢掉
        if intel_weight and intel_weight != 1.0:
            value = round(value * float(intel_weight), 2)
            level = risk_model.level_for(value)
        item["count"] = count
        if value > previous:
            # 分数没有上升就不写库：持续攻击且次数系数已封顶时，避免每批都产生一次写操作
            with side_channel("风险分回写", level=logging.DEBUG):
                await storage.update_alert(alert_id, {"risk_score": value, "risk_level": level})
            item["risk"] = value
        self._active[key] = item

    def last_risk(self, rule_id: str, group_key: str) -> tuple[float, str]:
        """取某分组当前记录的风险分与等级（供通知等旁路使用）。

        没有记录时返回 (0.0, "low")，调用方自行决定回退策略。
        """
        item = self._active.get((rule_id, group_key)) or {}
        value = float(item.get("risk", 0.0))
        return value, risk_model.level_for(value)

    def prune(self) -> None:
        """清理已过期的冷却记录。"""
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
