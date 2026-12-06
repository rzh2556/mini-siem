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
        geo_cache: dict[str, Any] = {}
        alert_count = 0
        accepted = 0
        now = datetime.now(timezone.utc)
        clamped = 0
        parsed: list[LogEvent] = []

        for item in events:
            try:
                event = build_event(host, source_type, item.raw, item.fields)
            except Exception as exc:  # 单条解析异常不影响整批数据
                logger.warning("事件归一化失败，已跳过: %s", exc)
                continue
            if item.timestamp:
                # 采集方时间戳允许与本地时间存在偏差（跨时区/时钟不准），但无时区的
                # 取值按其本地时区理解，避免同一批次内出现 ±8 小时偏斜。
                ts = item.timestamp
                event.timestamp = ts if ts.tzinfo else ts.replace(tzinfo=LOCAL_TZ)
            if event.timestamp > now + MAX_FUTURE_SKEW:
                # 未来时间戳一律钳制到当前时间，防止用日志内容操控冷却/时段判定
                event.timestamp = datetime.now(timezone.utc)
                clamped += 1
            event.batch_id = batch_id
            accepted += 1
            parsed.append(event)

        if parsed:
            # 资产自动发现：只做内存判定 + 每批一次批量落库，放在最前面是为了
            # 让后续告警页按 host 反查资产时能立刻查到。失败已在 observe() 内部吞掉。
            if self.asset_discovery is not None:
                await self.asset_discovery.observe([event.host for event in parsed], now)
            geo_cache = await self._enrich_geo(parsed)
            # 威胁情报匹配：命中 IOC 的事件打上标签，并把加成系数随命中结果传给告警聚合
            intel_hits = self._match_intel(parsed)
            # 规则匹配是纯 CPU 计算（正则 + 字段遍历），整批丢到线程里跑。
            # 同步跑在事件循环上时，一批 2000 条日志会让健康检查、页面请求全部排队。
            hits_batch = await asyncio.to_thread(self._match_batch, parsed)
            docs: list[tuple[str, dict[str, Any]]] = []
            for index, (event, hits) in enumerate(zip(parsed, hits_batch)):
                intel = intel_hits[index] if index < len(intel_hits) else None
                if intel:
                    # 命中情报的事件打标签，便于日志检索页直接筛出来
                    event.tags = sorted(set(event.tags) | {"threat_intel", intel["threat"]})
                for hit in hits:
                    created = await self._handle_hit(hit, geo_cache, now, realtime, intel)
                    if created:
                        alert_count += 1
                    event.matched_rules.append(hit.rule.id)
                    event.tags = sorted(set(event.tags) | set(hit.rule.tags))
                docs.append((self.storage.log_index_for(event.timestamp), event.es_doc()))
            # 分片写库：整批文档一次性序列化会在大批量上传时抬高内存峰值
            for start in range(0, len(docs), self.INDEX_CHUNK):
                await self.storage.bulk_index_logs(docs[start : start + self.INDEX_CHUNK])
        if clamped:
            logger.warning(
                "本批 %s 条事件的时间戳超前当前时间 5 分钟以上，已钳制为当前时间"
                "（请检查采集主机时钟或日志时间格式）",
                clamped,
            )
        return IngestResponse(accepted=accepted, alerts=alert_count)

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

    async def _handle_hit(
        self,
        hit: RuleHit,
        geo_cache: dict[str, Any],
        observed_at: datetime,
        realtime: bool = False,
        intel: dict[str, Any] | None = None,
    ) -> bool:
        """处理单次规则命中：阈值判断、首次出现判断、告警创建/合并。

        ``observed_at`` 是本批的处理时刻（墙钟），只用于冷却与阈值窗口判定；
        事件时间 ``hit.event.timestamp`` 只用于展示与首次出现检测。

        ``intel`` 是该事件命中威胁情报的结果，用于在告警上打标签并提升风险分。
        """
        rule = hit.rule
        event = hit.event
        # 部分规则（如 syslog 里的 "Accepted ... from IP"）只在正则里抓到源 IP，
        # 解析器不一定填了 event.src_ip；这里回退到正则/分组值，否则白名单与内网
        # 抑制失效、告警丢源 IP，攻击面 / Top 攻击者 / 自动封禁全部跟着失效。
        extracted = hit.extracted or {}
        src_ip = event.src_ip or extracted.get("src_ip") or hit.groups.get("src_ip")

        if self.aggregator.should_suppress(rule, src_ip):
            return False

        group_key = hit.group_key
        # 若该分组已处于冷却窗口内（同一攻击仍在持续），直接合并进已有告警而不再计数，
        # 避免持续攻击每隔 N 次就新产生一条重复告警。
        in_cooldown = (
            self.aggregator.active_alert_id(rule.id, group_key, observed_at) is not None
        )

        observed = 0
        if rule.type == "threshold" and rule.threshold and not in_cooldown:
            observed = self.counter.add(rule.id, group_key, observed_at, rule.threshold.window)
            if observed < rule.threshold.count:
                return False
            self.counter.reset(rule.id, group_key)

        if rule.type == "first_seen" and not await self._is_first_seen(rule, hit):
            return False

        description = format_description(rule, hit)
        if rule.type == "threshold" and rule.threshold:
            # 文案里写实际观测次数，而不是配置阈值（否则运维会把常量当成真实频率）
            description = (
                f"{description}（{rule.threshold.window} 秒内累计 "
                f"{observed or rule.threshold.count} 次，分组 {group_key}）"
            )

        # 解析器没填的字段再回退到正则/分组，保证告警上的源 IP、账号不缺
        dst_ip = event.dst_ip or extracted.get("dst_ip")
        user = event.user or extracted.get("user") or hit.groups.get("user")
        sample = AlertSample(
            timestamp=event.timestamp,
            host=event.host,
            src_ip=src_ip,
            raw=(event.raw or event.message)[:1000],
        )
        fields = {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "host": event.host,
            "user": user,
        }
        geo = geo_cache.get(src_ip) if src_ip else None
        alert_id, is_new = await self.aggregator.open_or_update(
            storage=self.storage,
            rule=rule,
            group_key=group_key,
            fields=fields,
            description=description,
            sample=sample,
            timestamp=event.timestamp,
            geo=geo.model_dump() if geo else None,
            observed_at=observed_at,
            intel_weight=(intel or {}).get("weight", 1.0),
        )

        # 静默判定：命中时告警照常入库，但标记为 silenced 并跳过通知与响应编排。
        # 与 suppression.ignore_ips 的区别是「不丢弃」——静默的告警可在静默栏查看与追溯。
        silenced = None
        if self.silence is not None:
            silenced = self.silence.match(
                rule_id=rule.id, src_ip=src_ip, host=event.host, user=user
            )
            if silenced is not None and is_new:
                try:
                    await self.storage.update_alert(
                        alert_id,
                        {
                            "silenced": True,
                            "silence_id": silenced["id"],
                            "silence_reason": silenced.get("reason") or "",
                        },
                    )
                except Exception as exc:  # noqa: BLE001 - 打标失败不影响主流程
                    logger.warning("标记静默告警失败：%s", exc)
                self.silence.record_hit(silenced["id"], observed_at)
        # 风险分由聚合器计算，这里取回最新的用于通知内容
        risk_score, risk_level = self.aggregator.last_risk(rule.id, group_key)
        if risk_score <= 0:
            risk_score, risk_level = risk_model.score(
                self.aggregator.risk_params, rule.severity, 0, event.timestamp, 1
            )
        if is_new and silenced is None and self.firewall is not None and realtime:
            # 只有实时采集的新告警才触发封禁，且不阻塞日志接收。
            # 静默告警不封禁：用户已确认该来源无害，自动封禁会造成误伤。
            self._schedule_ban(
                {
                    "id": alert_id,
                    "src_ip": src_ip,
                    "severity": rule.severity,
                },
                rule.id,
                rule.name,
            )
        if is_new and silenced is None and (self.notifier is not None or self.responder is not None):
            # 通知与响应编排都需要同一份告警上下文，构造一次后复用
            alert_context = {
                "id": alert_id,
                "rule_id": rule.id,
                "rule_name": rule.name,
                "severity": rule.severity,
                "risk_score": risk_score,
                "risk_level": risk_level,
                "host": event.host,
                "src_ip": src_ip,
                "count": 1,
                "last_seen": event.timestamp.isoformat(),
                "description": description,
            }
            if self.notifier is not None:
                # 预警通知走后台任务：发送失败只统计，不影响日志接收
                self._schedule_notify(alert_context)
            if self.responder is not None:
                # 响应编排同样走后台任务：剧本里可能封禁 IP、建工单、调外部接口
                self._schedule_respond(alert_context, realtime)
        return is_new

    def _schedule_ban(self, alert: dict[str, Any], rule_id: str, rule_name: str) -> None:
        """把封禁动作排到后台任务，失败只记日志。"""
        if self.firewall is None:
            return
        firewall = self.firewall

        async def runner() -> None:
            try:
                await firewall.handle_alert(alert, rule_id, rule_name)
            except Exception as exc:  # 封禁属于旁路能力，绝不能影响日志处理
                logger.warning("自动封禁执行异常（规则 %s）：%s", rule_id, exc)

        task = asyncio.create_task(runner())
        self._firewall_tasks.add(task)
        task.add_done_callback(self._firewall_tasks.discard)

    def _schedule_notify(self, alert: dict[str, Any]) -> None:
        """把通知发送排到后台任务，失败只记日志与统计。"""
        if self.notifier is None:
            return
        notifier = self.notifier

        async def runner() -> None:
            try:
                await notifier.notify_alert(alert)
            except Exception as exc:  # noqa: BLE001 - 通知属于旁路能力
                logger.warning("预警通知执行异常：%s", exc)

        task = asyncio.create_task(runner())
        self._firewall_tasks.add(task)
        task.add_done_callback(self._firewall_tasks.discard)

    def _schedule_respond(self, alert: dict[str, Any], realtime: bool) -> None:
        """把响应剧本执行排到后台任务，失败只记日志。"""
        if self.responder is None:
            return
        responder = self.responder

        async def runner() -> None:
            try:
                runs = await responder.handle_alert(alert, realtime=realtime)
                for run in runs:
                    logger.info(
                        "响应剧本「%s」已执行（%s）：成功 %s / 失败 %s",
                        run["playbook_name"],
                        run["trigger_reason"],
                        run["succeeded"],
                        run["failed"],
                    )
            except Exception as exc:  # noqa: BLE001 - 响应编排属于旁路能力
                logger.warning("响应编排执行异常：%s", exc)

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
        try:
            seen = await self.storage.count(self.storage.log_index_pattern, query)
        except Exception as exc:  # 查询失败时保守处理，不误报
            logger.warning("首次出现检测查询失败: %s", exc)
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
