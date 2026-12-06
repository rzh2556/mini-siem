"""应用全局状态容器：集中持有存储、规则引擎等单例对象。"""
from __future__ import annotations

from app.assets.discovery import AssetDiscovery
from app.assets.store import AssetStore
from app.engine.ai import AIConfig, AnalysisGate
from app.engine.aggregator import AlertAggregator
from app.engine.firewall import FirewallManager
from app.engine.geoip import GeoIPResolver
from app.engine.matcher import RuleEngine
from app.engine.notify import Notifier
from app.engine.pipeline import IngestPipeline
from app.engine.response import ResponseEngine
from app.engine.rule_loader import RuleLoader
from app.engine.silence import SilenceStore
from app.intel.store import IntelStore
from app.ops.store import OperationsStore
from app.storage import StorageBackend
from app.system import SystemStore
from app.tickets.store import TicketStore


class AppState:
    """保存全局单例组件，供 API 依赖注入使用。"""

    storage: StorageBackend | None = None
    system: SystemStore | None = None
    loader: RuleLoader | None = None
    engine: RuleEngine | None = None
    aggregator: AlertAggregator | None = None
    geoip: GeoIPResolver | None = None
    pipeline: IngestPipeline | None = None
    # 防火墙联动：只对实时采集（Agent 上报）产生的告警生效
    firewall: FirewallManager | None = None
    # AI 分析：配置常驻内存（后台保存时热更新），并发闸门限制同时请求数
    ai: AIConfig | None = None
    ai_gate: AnalysisGate | None = None
    # 资产库（独立 data/ops.db）与自动发现调度器
    assets: AssetStore | None = None
    asset_discovery: AssetDiscovery | None = None
    # 工单库：与资产库共用 ops.db 的同一连接，由 AssetStore 提供底层连接与锁
    tickets: TicketStore | None = None
    # 安全运营台账：漏洞 / 合规 / 知识库
    ops: OperationsStore | None = None
    # 威胁情报库（IOC 内存索引）
    intel: IntelStore | None = None
    # 预警通知调度器
    notifier: Notifier | None = None
    # 自动化响应编排引擎（剧本与执行记录常驻内存，剧本可持久化）
    responder: ResponseEngine | None = None
    # 异常行为检测基线（启动后由维护任务异步建立）
    anomaly_baseline: dict | None = None
    # 告警静默规则（规则常驻内存，持久化到系统库）
    silence: SilenceStore | None = None

    @property
    def ready(self) -> bool:
        """判断各组件是否已初始化完成。"""
        return self.pipeline is not None and self.storage is not None


state = AppState()
