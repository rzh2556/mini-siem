"""日志处理管道：归一化 -> GeoIP 富化 -> 规则匹配 -> 告警聚合 -> 落库。"""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

from app.engine.aggregator import AlertAggregator, ThresholdCounter
from app.engine.firewall import FirewallManager
from app.engine.geoip import GeoIPResolver
from app.engine.matcher import (
    LOCAL_TZ,
    RuleEngine,
    RuleHit,
    format_description,
    get_field_value,
)
from app.engine import risk as risk_model
from app.engine.rule_loader import RuleLoader
from app.models.schemas import AlertSample, IngestEvent, IngestResponse, LogEvent, Rule
from app.normalize.parsers import build_event
from app.storage import StorageBackend
from app.utils.side_channel import side_channel

if TYPE_CHECKING:  # 仅用于类型标注：运行时避免与 app.assets 形成循环导入
    from app.assets.discovery import AssetDiscovery
    from app.engine.notify import Notifier
    from app.engine.response import ResponseEngine
    from app.engine.silence import SilenceStore
    from app.intel.store import IntelStore

logger = logging.getLogger(__name__)

# 允许采集方时间戳领先本机时钟的上限：超过即视为时钟错误并钳制为当前时间。
# 不钳制的话，未来时间戳会让攻击者永久占据告警冷却窗口（真实攻击被静默丢弃），
# 也会污染时间线与时段规则。
MAX_FUTURE_SKEW = timedelta(minutes=5)

# 单条告警最多保留的样本数由存储层 increment_alert 控制（SQLite/ES 均为 10 条）


class IngestPipeline:

    # 单批 GeoIP 富化的并发上限：在线解析要走 HTTP，串行 await 时一批不同源 IP 的
    # 日志会排成一条长队。
    GEO_CONCURRENCY = 8
    # 入库分片大小：避免整批文档同时驻留内存后再序列化。
    INDEX_CHUNK = 1000

    def __init__(
        self,
        storage: StorageBackend,
        loader: RuleLoader,
        engine: RuleEngine,
        aggregator: AlertAggregator,
        geoip: GeoIPResolver,
        firewall: FirewallManager | None = None,
        asset_discovery: "AssetDiscovery | None" = None,
        intel: "IntelStore | None" = None,
        notifier: "Notifier | None" = None,
        responder: "ResponseEngine | None" = None,
        silence: "SilenceStore | None" = None,
    ) -> None:
        self.storage = storage
        self.loader = loader
        self.engine = engine
        self.aggregator = aggregator
        self.geoip = geoip
        self.firewall = firewall
        self.asset_discovery = asset_discovery
        self.intel = intel
        self.notifier = notifier
        self.responder = responder
        self.silence = silence
        self.counter = ThresholdCounter()
        self._firewall_tasks: set[asyncio.Task[Any]] = set()

    def reload_rules(self) -> int:
        rules = self.loader.load()
        self.engine.set_rules(rules)
        return len(self.engine.rules)


    def _parse_events(
        self,
        host: str,
        source_type: str,
        events: list[IngestEvent],
        batch_id: str | None,
    ) -> tuple[list[LogEvent], int]:
        now = datetime.now(timezone.utc)
        parsed: list[LogEvent] = []
        clamped = 0

        for item in events:
            try:
                event = build_event(host, source_type, item.raw, item.fields)
            except Exception as exc:  # 单条解析异常不影响整批数据
                logger.warning("事件归一化失败，已跳过: %s", exc)
                continue
            if item.timestamp:
                ts = item.timestamp
                event.timestamp = ts if ts.tzinfo else ts.replace(tzinfo=LOCAL_TZ)
            if event.timestamp > now + MAX_FUTURE_SKEW:
                event.timestamp = datetime.now(timezone.utc)
                clamped += 1
            event.batch_id = batch_id
            parsed.append(event)

        if clamped:
            logger.warning(
                "本批 %s 条事件的时间戳超前当前时间 5 分钟以上，已钳制为当前时间"
                "（请检查采集主机时钟或日志时间格式）",
                clamped,
            )
        return parsed, clamped

    async def _run_detection_pipeline(
        self,
        parsed: list[LogEvent],
        now: datetime,
        realtime: bool,
    ) -> tuple[int, dict[str, Any]]:
        """对已解析的事件执行规则匹配与写库，返回 (新告警数, GeoIP 缓存)。"""
        alert_count = 0

        if self.asset_discovery is not None:
            await self.asset_discovery.observe([event.host for event in parsed], now)

        geo_cache = await self._enrich_geo(parsed)
        intel_hits = self._match_intel(parsed)
        hits_batch = await asyncio.to_thread(self._match_batch, parsed)

        docs: list[tuple[str, dict[str, Any]]] = []
        for index, (event, hits) in enumerate(zip(parsed, hits_batch)):
            intel = intel_hits[index] if index < len(intel_hits) else None
            if intel:
                event.tags = sorted(set(event.tags) | {"threat_intel", intel["threat"]})
            for hit in hits:
                created = await self._handle_hit(hit, geo_cache, now, realtime, intel)
                if created:
                    alert_count += 1
                event.matched_rules.append(hit.rule.id)
                event.tags = sorted(set(event.tags) | set(hit.rule.tags))
            docs.append((self.storage.log_index_for(event.timestamp), event.es_doc()))

        for start in range(0, len(docs), self.INDEX_CHUNK):
            await self.storage.bulk_index_logs(docs[start : start + self.INDEX_CHUNK])

        return alert_count, geo_cache

    async def process(
        self,
        host: str,
        source_type: str,
        events: list[IngestEvent],
        batch_id: str | None = None,
        realtime: bool = False,
    ) -> IngestResponse:
        """处理一批上报事件；实时上报（realtime=True）的新告警才会触发防火墙封禁，历史上传不触发。"""
        now = datetime.now(timezone.utc)

        parsed, _clamped = self._parse_events(host, source_type, events, batch_id)
        if not parsed:
            return IngestResponse(accepted=0, alerts=0)

        alert_count, _geo_cache = await self._run_detection_pipeline(parsed, now, realtime)

        return IngestResponse(accepted=len(parsed), alerts=alert_count)

    async def _enrich_geo(self, events: list[LogEvent]) -> dict[str, Any]:
        """为本批事件补齐 GeoIP，返回 src_ip -> GeoInfo 映射（去重后有限并发）。"""
        cache: dict[str, Any] = {}
        ips = list(dict.fromkeys(event.src_ip for event in events if event.src_ip))
        if ips:
            limit = asyncio.Semaphore(self.GEO_CONCURRENCY)

            async def resolve(ip: str) -> None:
                async with limit:
                    try:
                        cache[ip] = await self.geoip.resolve(ip)
                    except Exception as exc:  # 富化失败不应影响日志入库
                        logger.debug("GeoIP 解析失败 %s: %s", ip, exc)
                        cache[ip] = None

            await asyncio.gather(*(resolve(ip) for ip in ips))
        for event in events:
            if event.src_ip and cache.get(event.src_ip):
                event.geo = cache[event.src_ip]
        return cache

    def _match_intel(self, events: list[LogEvent]) -> list[dict[str, Any] | None]:
        """用内存 IOC 索引比对整批事件，返回等长命中结果（命中计数异步回写）。"""
        if self.intel is None:
            return [None] * len(events)
        results: list[dict[str, Any] | None] = []
        try:
            for event in events:
                hit = self.intel.match(event)
                results.append(hit)
                if hit:
                    self.intel.record_hit(hit["ioc_type"], hit["value"])
        except Exception as exc:  # noqa: BLE001 - 情报匹配失败不能影响日志入库
            logger.warning("威胁情报匹配失败（已跳过本批）：%s", exc)
            return [None] * len(events)
        return results

    def _match_batch(self, events: list[LogEvent]) -> list[list[RuleHit]]:
        results: list[list[RuleHit]] = []
        for event in events:
            try:
                results.append(self.engine.evaluate(event))
            except Exception as exc:  # 单条事件匹配异常不应丢掉整批日志
                logger.error("规则匹配异常，已跳过该事件: %s", exc, exc_info=True)
                results.append([])
        return results


    def _resolve_hit_context(self, hit: RuleHit) -> dict[str, Any]:
        """从命中事件提取告警字段：event 字段 > 正则命名分组 > groups 键值。"""
        event = hit.event
        extracted = hit.extracted or {}
        src_ip = event.src_ip or extracted.get("src_ip") or hit.groups.get("src_ip")
        dst_ip = event.dst_ip or extracted.get("dst_ip")
        user = event.user or extracted.get("user") or hit.groups.get("user")
        return {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "host": event.host,
            "user": user,
            "sample": AlertSample(
                timestamp=event.timestamp,
                host=event.host,
                src_ip=src_ip,
                raw=(event.raw or event.message)[:1000],
            ),
            "group_key": hit.group_key,
        }

    async def _check_hit_thresholds(
        self,
        rule: Rule,
        hit: RuleHit,
        src_ip: str | None,
        group_key: str,
        observed_at: datetime,
    ) -> tuple[str, int] | None:
        """执行阈值/冷却/首次出现检查，不满足时返回 None。"""
        if self.aggregator.should_suppress(rule, src_ip):
            return None

        in_cooldown = (
            self.aggregator.active_alert_id(rule.id, group_key, observed_at) is not None
        )

        observed = 0
        if rule.type == "threshold" and rule.threshold and not in_cooldown:
            observed = self.counter.add(rule.id, group_key, observed_at, rule.threshold.window)
            if observed < rule.threshold.count:
                return None
            self.counter.reset(rule.id, group_key)

        if rule.type == "first_seen" and not await self._is_first_seen(rule, hit):
            return None

        description = format_description(rule, hit)
        if rule.type == "threshold" and rule.threshold:
            description = (
                f"{description}（{rule.threshold.window} 秒内累计 "
                f"{observed or rule.threshold.count} 次，分组 {group_key}）"
            )
        return description, observed

    async def _apply_silence(
        self,
        alert_id: str,
        rule: Rule,
        src_ip: str | None,
        host: str | None,
        user: str | None,
        is_new: bool,
        observed_at: datetime,
    ) -> dict[str, Any] | None:
        """命中静默规则时返回命中信息，供后续绕过通知与封禁使用。"""
        if self.silence is None:
            return None
        silenced = self.silence.match(
            rule_id=rule.id, src_ip=src_ip, host=host, user=user,
        )
        if silenced is not None and is_new:
            with side_channel("标记静默告警"):
                await self.storage.update_alert(
                    alert_id,
                    {
                        "silenced": True,
                        "silence_id": silenced["id"],
                        "silence_reason": silenced.get("reason") or "",
                    },
                )
            self.silence.record_hit(silenced["id"], observed_at)
        return silenced

    async def _handle_hit(
        self,
        hit: RuleHit,
        geo_cache: dict[str, Any],
        observed_at: datetime,
        realtime: bool = False,
        intel: dict[str, Any] | None = None,
    ) -> bool:
        """处理单次规则命中：observed_at（处理时刻）只用于冷却与阈值窗口，事件时间只用于展示与首次出现检测。"""
        rule = hit.rule
        event = hit.event

        ctx = self._resolve_hit_context(hit)
        src_ip = ctx["src_ip"]
        group_key = ctx["group_key"]

        thresholds = await self._check_hit_thresholds(rule, hit, src_ip, group_key, observed_at)
        if thresholds is None:
            return False
        description, observed = thresholds

        geo = geo_cache.get(src_ip) if src_ip else None
        alert_id, is_new = await self.aggregator.open_or_update(
            storage=self.storage,
            rule=rule,
            group_key=group_key,
            fields={k: v for k, v in ctx.items() if k in ("src_ip", "dst_ip", "host", "user")},
            description=description,
            sample=ctx["sample"],
            timestamp=event.timestamp,
            geo=geo.model_dump() if geo else None,
            observed_at=observed_at,
            intel_weight=(intel or {}).get("weight", 1.0),
            intel=intel,
        )

        silenced = await self._apply_silence(
            alert_id, rule, src_ip, ctx["host"], ctx["user"], is_new, observed_at,
        )

        risk_score, risk_level = self.aggregator.last_risk(rule.id, group_key)
        if risk_score <= 0:
            risk_score, risk_level = risk_model.score(
                self.aggregator.risk_params, rule.severity, 0, event.timestamp, 1,
            )

        if is_new and silenced is None:
            if self.firewall is not None and realtime:
                self._schedule_background(
                    self.firewall.auto_ban_on_alert(
                        {"id": alert_id, "src_ip": src_ip, "severity": rule.severity, "host": event.host},
                        rule.id, rule.name,
                    ),
                    error_msg=f"自动封禁执行异常（规则 {rule.id}）",
                )
            if self.notifier is not None or self.responder is not None:
                alert_context = {
                    "id": alert_id, "rule_id": rule.id, "rule_name": rule.name,
                    "severity": rule.severity, "risk_score": risk_score, "risk_level": risk_level,
                    "host": event.host, "src_ip": src_ip, "count": 1,
                    "last_seen": event.timestamp.isoformat(), "description": description,
                }
                if self.notifier is not None:
                    self._schedule_background(
                        self.notifier.notify_alert(alert_context),
                        error_msg="预警通知执行异常",
                    )
                if self.responder is not None:
                    async def _respond_runner() -> None:
                        runs = await self.responder.handle_alert(alert_context, realtime=realtime)
                        for run in runs:
                            logger.info(
                                "响应剧本「%s」已执行（%s）：成功 %s / 失败 %s",
                                run["playbook_name"], run["trigger_reason"],
                                run["succeeded"], run["failed"],
                            )
                    self._schedule_background(_respond_runner(), error_msg="响应编排执行异常")

        return is_new

    def _schedule_background(self, coro: "asyncio.Future[Any] | Any", error_msg: str = "后台任务异常") -> None:
        """把协程排到后台任务中执行，失败只记日志，不影响主流程。"""
        async def runner() -> None:
            try:
                await coro
            except Exception as exc:
                logger.warning("%s：%s", error_msg, exc)

        task = asyncio.create_task(runner())
        self._firewall_tasks.add(task)
        task.add_done_callback(self._firewall_tasks.discard)

    async def wait_firewall_tasks(self) -> None:
        if not self._firewall_tasks:
            return
        pending = list(self._firewall_tasks)
        await asyncio.gather(*pending, return_exceptions=True)

    async def _is_first_seen(self, rule: Rule, hit: RuleHit) -> bool:
        """判断该组合是否首次出现；用 lt 排除本事件自身，查询失败时保守返回 False。"""
        fields = [f.strip() for f in rule.first_seen_field.split(",") if f.strip()]
        must: list[dict[str, Any]] = []
        for field in fields:
            value = get_field_value(hit.event, field, hit.extracted)
            if not value:
                return False
            must.append({"term": {field: value}})

        event_time = hit.event.timestamp
        since = event_time - timedelta(seconds=rule.first_seen_lookback)
        query = {
            "bool": {
                "filter": [
                    {"bool": {"must": must}},
                    {"range": {"@timestamp": {"gte": since.isoformat(), "lt": event_time.isoformat()}}},
                ]
            }
        }
        seen: int | None = None
        with side_channel("首次出现检测查询"):
            seen = await self.storage.count(self.storage.log_index_pattern, query)
        if seen is None:
            return False
        return seen == 0


    def prune_state(self) -> None:
        now = datetime.now(timezone.utc)
        self.counter.prune(now - timedelta(hours=1))
        self.aggregator.prune()

    async def close(self) -> None:
        await self.wait_firewall_tasks()
