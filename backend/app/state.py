"""应用全局状态容器：集中持有存储、规则引擎等单例对象。"""
from __future__ import annotations

from app.assets.discovery import AssetDiscovery
from app.assets.store import AssetStore
from app.engine.ai import AIConfig, AnalysisGate
from app.engine.aggregator import AlertAggregator
from app.engine.firewall import FirewallManager
from app.engine.geoip import GeoIPResolver
from app.engine.ingest_envelope import IngestCrypto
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

    storage: StorageBackend | None = None
    system: SystemStore | None = None
    loader: RuleLoader | None = None
    engine: RuleEngine | None = None
    aggregator: AlertAggregator | None = None
    geoip: GeoIPResolver | None = None
    pipeline: IngestPipeline | None = None
    firewall: FirewallManager | None = None
    ingest_crypto: IngestCrypto | None = None
    ai: AIConfig | None = None
    ai_gate: AnalysisGate | None = None
    assets: AssetStore | None = None
    asset_discovery: AssetDiscovery | None = None
    tickets: TicketStore | None = None
    ops: OperationsStore | None = None
    intel: IntelStore | None = None
    notifier: Notifier | None = None
    responder: ResponseEngine | None = None
    anomaly_baseline: dict | None = None
    silence: SilenceStore | None = None

    @property
    def ready(self) -> bool:
        return self.pipeline is not None and self.storage is not None


state = AppState()
