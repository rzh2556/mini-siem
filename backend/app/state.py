"""应用全局状态容器：集中持有存储、规则引擎等单例对象。"""
from __future__ import annotations

from app.engine.ai import AIConfig, AnalysisGate
from app.engine.aggregator import AlertAggregator
from app.engine.firewall import FirewallManager
from app.engine.geoip import GeoIPResolver
from app.engine.matcher import RuleEngine
from app.engine.pipeline import IngestPipeline
from app.engine.rule_loader import RuleLoader
from app.storage import StorageBackend
from app.system import SystemStore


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

    @property
    def ready(self) -> bool:
        """判断各组件是否已初始化完成。"""
        return self.pipeline is not None and self.storage is not None


state = AppState()
