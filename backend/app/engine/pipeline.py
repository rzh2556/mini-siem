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
    """采集管道核心类，串起解析、检测与存储。"""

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
        """注入各依赖组件。"""
        self.storage = storage
        self.loader = loader
        self.engine = engine
        self.aggregator = aggregator
        self.geoip = geoip
        self.firewall = firewall
        # 资产自动发现（旁路能力，失败不影响日志入库）
        self.asset_discovery = asset_discovery
        # 威胁情报库（内存索引，命中后提升告警风险分）
        self.intel = intel
        # 预警通知调度器（后台任务，失败不影响日志入库）
        self.notifier = notifier
        # 自动化响应编排：告警落库后按剧本条件触发，动作失败不影响告警本身
        self.responder = responder
        # 告警静默规则：命中时告警入库但不提醒（可在静默栏查看与解除）
        self.silence = silence
        self.counter = ThresholdCounter()
        # 封禁动作（可能包含外部命令）放到独立任务里执行，避免拖慢日志接收
        self._firewall_tasks: set[asyncio.Task[Any]] = set()

    def reload_rules(self) -> int:
        """重新加载规则并同步到匹配引擎，返回启用规则数量。"""
        rules = self.loader.load()
        self.engine.set_rules(rules)
        return len(self.engine.rules)

    # ---------------- 主流程 ----------------

    def _parse_events(
        self,
        host: str,
        source_type: str,
        events: list[IngestEvent],
        batch_id: str | None,
    ) -> tuple[list[LogEvent], int]:
        """逐条解析原始事件为统一 LogEvent，处理时间戳钳制。

        返回 (解析后事件列表, 被钳制条数)。
        """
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
        """对已解析的事件执行富化 + 规则匹配 + 写库，返回 (新告警数, GeoIP 缓存)。

        GeoIP 缓存后续会在 `_handle_hit` 中按 src_ip 取值，避免重复解析。
        """
        alert_count = 0

        # 资产自动发现：放在最前面，告警页反查资产时能立刻查到
        if self.asset_discovery is not None:
            await self.asset_discovery.observe([event.host for event in parsed], now)

        geo_cache = await self._enrich_geo(parsed)
        intel_hits = self._match_intel(parsed)
        # 规则匹配是纯 CPU 计算，丢线程避免阻塞事件循环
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

        # 分片写库，避免整批序列化抬高内存峰值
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
        """处理一批上报事件，返回接收条数与产生/合并的告警数。

        batch_id 为日志文件上传批次号（Agent 直报时为 None），会写入每条日志，
        供日志检索页按批次整体查看与删除。

        ``realtime=True`` 表示这是 Agent 实时上报的数据，新告警会触发防火墙封禁；
        网页/API 上传的历史日志一律为 False——离线数据不代表正在发生的攻击。
        """
        now = datetime.now(timezone.utc)

        # 1. 解析原始事件
        parsed, _clamped = self._parse_events(host, source_type, events, batch_id)
        if not parsed:
            return IngestResponse(accepted=0, alerts=0)

        # 2. 富化 + 匹配 + 入库
        alert_count, _geo_cache = await self._run_detection_pipeline(parsed, now, realtime)

        return IngestResponse(accepted=len(parsed), alerts=alert_count)

    async def _enrich_geo(self, events: list[LogEvent]) -> dict[str, Any]:
        """为本批事件补齐 GeoIP，返回 ``src_ip -> GeoInfo`` 映射。

        去重后有限并发：原实现对每条事件串行 ``await geoip.resolve()``，一批 2000 条
        不同源 IP 的日志会产生 2000 次串行查询（走网络时这里就是吞吐瓶颈）。
        """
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
        """用内存 IOC 索引比对整批事件，返回与 events 等长的命中结果。

        情报匹配是纯内存的 set 查询，比规则正则还快，因此直接同步执行；
        命中计数回写放后台，避免每条命中都写一次库（失败已在 store 内部吞掉）。
        """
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
        """整批执行规则匹配（CPU 密集，由线程池调用，见 ``process``）。"""
        results: list[list[RuleHit]] = []
        for event in events:
            try:
                results.append(self.engine.evaluate(event))
            except Exception as exc:  # 单条事件匹配异常不应丢掉整批日志
                logger.error("规则匹配异常，已跳过该事件: %s", exc, exc_info=True)
                results.append([])
        return results

    # ---------------- 命中处理：拆分后的子方法 ----------------

    def _resolve_hit_context(self, hit: RuleHit) -> dict[str, Any]:
        """从命中事件中提取告警所需的全部字段（源 IP / 目标 IP / 账号等）。

        解析器可能未填部分字段，这里按优先级回退：event 字段 > 正则命名分组 >
        groups 键值，保证告警上的源 IP、账号不缺。
        """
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
        """执行阈值/冷却/首次出现检查，返回 (描述文案, 观测次数)；不满足时返回 None。

        步骤：抑制判定 → 冷却检查 → 阈值计数 → 首次出现 → 构造描述。
        """
        # 1. 抑制判定（白名单/内网/等级不足）
        if self.aggregator.should_suppress(rule, src_ip):
            return None

        # 2. 冷却：同一分组仍在冷却窗口内 → 直接合并，不重新计数
        in_cooldown = (
            self.aggregator.active_alert_id(rule.id, group_key, observed_at) is not None
        )

        observed = 0
        # 3. 阈值计数（仅 threshold 类型 + 不在冷却内）
        if rule.type == "threshold" and rule.threshold and not in_cooldown:
            observed = self.counter.add(rule.id, group_key, observed_at, rule.threshold.window)
            if observed < rule.threshold.count:
                return None
            self.counter.reset(rule.id, group_key)

        # 4. 首次出现检测（仅 first_seen 类型）
        if rule.type == "first_seen" and not await self._is_first_seen(rule, hit):
            return None

        # 5. 构造描述文案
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
        """命中静默规则时给告警打标；未命中或无静默规则时返回 None。

        返回命中信息字典供后续绕过通知与封禁使用。
        """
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
        """处理单次规则命中：阈值判断 → 告警创建/合并 → 旁路动作（静默/封禁/通知/编排）。

        ``observed_at`` 是本批的处理时刻（墙钟），只用于冷却与阈值窗口判定；
        事件时间 ``hit.event.timestamp`` 只用于展示与首次出现检测。
        """
        rule = hit.rule
        event = hit.event

        # ---- 1. 字段提取 ----
        ctx = self._resolve_hit_context(hit)
        src_ip = ctx["src_ip"]
        group_key = ctx["group_key"]

        # ---- 2. 阈值/冷却/首次出现检查 ----
        thresholds = await self._check_hit_thresholds(rule, hit, src_ip, group_key, observed_at)
        if thresholds is None:
            return False
        description, observed = thresholds

        # ---- 3. 告警创建或合并 ----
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

        # ---- 4. 静默判定 ----
        silenced = await self._apply_silence(
            alert_id, rule, src_ip, ctx["host"], ctx["user"], is_new, observed_at,
        )

        # ---- 5. 风险评分 ----
        risk_score, risk_level = self.aggregator.last_risk(rule.id, group_key)
        if risk_score <= 0:
            risk_score, risk_level = risk_model.score(
                self.aggregator.risk_params, rule.severity, 0, event.timestamp, 1,
            )

        # ---- 6. 旁路动作（仅新告警 + 非静默） ----
        if is_new and silenced is None:
            # 封禁
            if self.firewall is not None and realtime:
                self._schedule_background(
                    self.firewall.auto_ban_on_alert(
                        {"id": alert_id, "src_ip": src_ip, "severity": rule.severity, "host": event.host},
                        rule.id, rule.name,
                    ),
                    error_msg=f"自动封禁执行异常（规则 {rule.id}）",
                )
            # 通知 + 响应编排（同一份上下文复用）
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
        """把协程排到后台任务中执行，失败只记日志，绝不影响主流程。

        用法示例::

            self._schedule_background(
                self.firewall.auto_ban_on_alert(alert, rule_id, rule_name),
                error_msg=f"自动封禁执行异常（规则 {rule_id}）",
            )
        """
        async def runner() -> None:
            try:
                await coro
            except Exception as exc:
                logger.warning("%s：%s", error_msg, exc)

        task = asyncio.create_task(runner())
        self._firewall_tasks.add(task)
        task.add_done_callback(self._firewall_tasks.discard)

    async def wait_firewall_tasks(self) -> None:
        """等待所有在途封禁任务结束（供关闭服务与测试使用）。"""
        if not self._firewall_tasks:
            return
        pending = list(self._firewall_tasks)
        await asyncio.gather(*pending, return_exceptions=True)

    async def _is_first_seen(self, rule: Rule, hit: RuleHit) -> bool:
        """判断“该组合是否首次出现”，用于识别异常登录（新 IP/新账号）。

        时间窗以事件时间（已钳制）为右端，用 ``lt`` 排除本事件自身；查询失败时保守返回
        False（宁可不告警，也不误报）。
        """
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
        # 查询失败时保守处理：seen 保持 None，直接返回 False（宁可不告警，也不误报）
        seen: int | None = None
        with side_channel("首次出现检测查询"):
            seen = await self.storage.count(self.storage.log_index_pattern, query)
        if seen is None:
            return False
        return seen == 0

    # ---------------- 维护 ----------------

    def prune_state(self) -> None:
        """定期清理内存态（阈值计数、冷却记录）。"""
        now = datetime.now(timezone.utc)
        self.counter.prune(now - timedelta(hours=1))
        self.aggregator.prune()

    async def close(self) -> None:
        """关闭时等待在途的封禁任务，避免任务被丢弃。"""
        await self.wait_firewall_tasks()
