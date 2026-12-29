from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["low", "medium", "high", "critical"]
AlertStatus = Literal["open", "acknowledged", "closed"]
SourceType = Literal[
    "nginx",      # Web 访问日志
    "apache",
    "ssh",        # SSH 认证
    "windows",    # Windows 事件日志
    "syslog",     # 通用系统日志
    "linux",      # Linux 系统/审计日志
    "firewall",   # 防火墙：iptables/ufw/pfsense/华为/思科 ACL
    "ids",        # 入侵检测：Snort/Suricata 告警
    "vpn",        # VPN 与堡垒机登录
    "waf",        # Web 应用防火墙
    "cef",        # 通用 CEF 格式（ArcSight 系安全设备）
    "leef",       # 通用 LEEF 格式（QRadar 系安全设备）
    "unknown",
]

AssetType = Literal["server", "terminal", "network", "security", "other", "unknown"]
AssetStatus = Literal["online", "offline", "unknown"]
AssetSource = Literal["manual", "auto"]


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class GeoInfo(BaseModel):

    country: str | None = None
    country_code: str | None = None
    city: str | None = None
    lat: float | None = None
    lon: float | None = None


class LogEvent(BaseModel):

    id: str | None = None
    # 所属上传批次（文件上传时写入；Agent 直报为 None），用于按批次查看与删除日志
    batch_id: str | None = None
    timestamp: datetime = Field(default_factory=utcnow)
    host: str = "unknown"
    source_type: SourceType = "unknown"
    level: str = "info"

    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None

    user: str | None = None
    method: str | None = None
    url: str | None = None
    path: str | None = None
    query: str | None = None
    status_code: int | None = None
    user_agent: str | None = None

    event_id: int | None = None
    channel: str | None = None
    process: str | None = None
    command: str | None = None

    message: str = ""
    raw: str = ""
    tags: list[str] = Field(default_factory=list)
    geo: GeoInfo | None = None
    matched_rules: list[str] = Field(default_factory=list)

    def es_doc(self) -> dict[str, Any]:
        """转换成写入 Elasticsearch 的文档结构（时间字段用 @timestamp）。"""
        doc = self.model_dump(exclude_none=True)
        doc.pop("id", None)
        doc["@timestamp"] = doc.pop("timestamp")
        return doc


class AlertSample(BaseModel):

    timestamp: datetime
    host: str | None = None
    src_ip: str | None = None
    raw: str = ""


class IntelHitInfo(BaseModel):
    """告警创建时命中的一条威胁情报（落库保存，便于在告警中心展示）。"""

    ioc_type: str
    value: str
    threat: str = "unknown"
    weight: float = 1.0


class Alert(BaseModel):
    """检测规则命中后生成的告警。"""

    id: str | None = None
    rule_id: str
    rule_name: str
    severity: Severity = "medium"
    status: AlertStatus = "open"

    first_seen: datetime = Field(default_factory=utcnow)
    last_seen: datetime = Field(default_factory=utcnow)
    count: int = 1
    group_key: str = ""

    src_ip: str | None = None
    dst_ip: str | None = None
    host: str | None = None
    user: str | None = None

    description: str = ""
    tags: list[str] = Field(default_factory=list)
    samples: list[AlertSample] = Field(default_factory=list)
    geo: GeoInfo | None = None
    ack_comment: str | None = None

    # 风险量化：落库时按「威胁等级 × 资产重要性 × 时间衰减 × 次数」计算并持久化，
    # 既能按风险分排序，也让历史告警带着当时的口径，不受后续权重调整影响。
    risk_score: float = 0.0
    risk_level: Literal["low", "medium", "high", "critical"] = "low"
    asset_importance: int = 0
    intel_hits: list[IntelHitInfo] = Field(default_factory=list)

    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)


class RuleCondition(BaseModel):
    """单条匹配条件：对某个归一化字段做正则/等值/包含比较。"""

    field: str = "raw"
    regex: str | None = None
    equals: Any | None = None
    contains: str | None = None
    not_contains: str | None = None
    in_: list[Any] | None = Field(default=None, alias="in")
    not_in: list[Any] | None = None
    gt: float | None = None
    gte: float | None = None
    lt: float | None = None
    lte: float | None = None

    model_config = {"populate_by_name": True}


class ThresholdConfig(BaseModel):

    count: int = 5
    window: int = 300
    group_by: list[str] = Field(default_factory=lambda: ["src_ip"])


class TimeWindowConfig(BaseModel):

    start: str = "08:00"
    end: str = "20:00"
    mode: Literal["inside", "outside"] = "outside"


class SuppressionConfig(BaseModel):

    cooldown: int | None = None
    ignore_ips: list[str] = Field(default_factory=list)
    ignore_internal: bool = False


class Rule(BaseModel):
    """检测规则（对应 rules/ 目录下的 YAML）。"""

    id: str
    name: str
    description: str = ""
    severity: Severity = "medium"
    type: Literal["match", "threshold", "first_seen"] = "match"
    enabled: bool = True
    log_types: list[str] = Field(default_factory=lambda: ["any"])
    tags: list[str] = Field(default_factory=list)

    all_of: list[RuleCondition] = Field(default_factory=list)
    any_of: list[RuleCondition] = Field(default_factory=list)
    time_window: TimeWindowConfig | None = None

    threshold: ThresholdConfig | None = None
    first_seen_field: str = "src_ip"
    first_seen_lookback: int = 30 * 24 * 3600
    suppression: SuppressionConfig = Field(default_factory=SuppressionConfig)

    enabled_source: str = "file"




class IngestEvent(BaseModel):

    raw: str = ""
    timestamp: datetime | None = None
    fields: dict[str, Any] = Field(default_factory=dict)


class IngestRequest(BaseModel):

    host: str = "unknown"
    source_type: SourceType = "unknown"
    events: list[IngestEvent] = Field(default_factory=list)


class IngestResponse(BaseModel):
    """上报结果。"""

    accepted: int
    alerts: int


class RuleUpdate(BaseModel):

    enabled: bool | None = None
    severity: Severity | None = None
    threshold: ThresholdConfig | None = None


class SigmaImportDocument(BaseModel):
    """批量导入中的单个文件/文档：name 用于结果展示，content 为 YAML 文本。"""

    name: str = Field(default="", max_length=255)
    content: str = ""


class SigmaImportRequest(BaseModel):
    """Sigma 规则 YAML 导入入参。

    - content：单段 YAML（内部可用 --- 分隔多条规则文档），兼容旧调用；
    - documents：批量模式，每项是一个文件内容（可同时传 content 与 documents，二者合并处理）。
    """

    content: str = ""
    overwrite: bool = False
    documents: list[SigmaImportDocument] | None = None


class SigmaImportItem(BaseModel):

    title: str
    sigma_id: str = ""
    rule_ids: list[str] = Field(default_factory=list)
    severity: str = "medium"
    status: str = "imported"
    warnings: list[str] = Field(default_factory=list)
    error: str = ""
    # 该结果来自哪个文件（批量导入时用于定位；单段 content 时为空）
    source: str = ""


class SigmaImportResponse(BaseModel):

    imported: int = 0
    skipped: int = 0
    failed: int = 0
    items: list[SigmaImportItem] = Field(default_factory=list)


class LoginRequest(BaseModel):

    username: str
    password: str


class LoginResponse(BaseModel):
    """登录成功后返回的 JWT 与账号信息。"""

    access_token: str
    token_type: str = "bearer"
    expires_at: datetime
    username: str
    must_change_password: bool = False
    role: str = "admin"
    display_name: str | None = None


class ChangePasswordRequest(BaseModel):

    old_password: str
    new_password: str


class SettingsUpdate(BaseModel):
    """后台可修改的运行参数，只提交需要修改的键。"""

    es_retention_days: int | None = Field(default=None, ge=1, le=3650)
    alert_cooldown: int | None = Field(default=None, ge=0, le=7 * 24 * 3600)
    min_alert_severity: Severity | None = None
    ip_whitelist: str | None = None
    ignore_internal_src: bool | None = None
    geoip_online_fallback: bool | None = None
    geoip_offline_only: bool | None = None
    geoip_prefer_online: bool | None = None
    geoip_db_path: str | None = None
    log_level: str | None = None
    cors_origins: str | None = None
    api_token: str | None = None
    agent_token: str | None = None
    agent_ingest_enabled: bool | None = None
    agent_ingest_encryption_required: bool | None = None
    rules_reload_interval: int | None = Field(default=None, ge=5, le=3600)
    max_upload_mb: int | None = Field(default=None, ge=1, le=4096)
    max_upload_lines: int | None = Field(default=None, ge=10_000, le=2_000_000)
    asset_auto_discovery: bool | None = None
    risk_half_life_hours: float | None = Field(default=None, ge=0.5, le=24 * 365)
    risk_severity_weights: dict[str, float] | None = None
    risk_importance_weights: dict[str, float] | None = None


class AlertUpdate(BaseModel):

    status: AlertStatus | None = None
    comment: str | None = None


class BulkAlertUpdate(BaseModel):

    ids: list[str]
    status: AlertStatus


class SearchResult(BaseModel):

    total: int
    items: list[dict[str, Any]]


class UploadPreviewItem(BaseModel):

    timestamp: datetime
    src_ip: str | None = None
    user: str | None = None
    level: str = "info"
    message: str = ""
    matched: list[str] = Field(default_factory=list)


class UploadResult(BaseModel):

    batch_id: str
    filename: str
    source_type: str
    auto_detected: bool
    total_lines: int
    accepted: int
    skipped: int
    alerts: int
    truncated: bool = False
    dropped_lines: int = 0
    preview: list[UploadPreviewItem] = Field(default_factory=list)


class UploadBatchItem(BaseModel):

    batch_id: str
    filename: str | None = None
    host: str | None = None
    source_type: str | None = None
    total: int = 0
    accepted: int = 0
    alerts: int = 0
    size_bytes: int = 0
    current: int = 0
    note: str | None = None
    created_at: str | None = None


class UploadBatchList(BaseModel):

    total: int
    items: list[UploadBatchItem] = Field(default_factory=list)


class DeleteResult(BaseModel):

    deleted: int = 0


class BulkLogDelete(BaseModel):

    ids: list[str] = Field(default_factory=list)




class AIProviderItem(BaseModel):

    key: str
    label: str
    base_url: str
    model: str
    protocol: str


class AIConfigUpdate(BaseModel):
    """AI 配置增量更新：未提交的字段保持原值。"""

    model_config = ConfigDict(protected_namespaces=())

    enabled: bool | None = None
    provider: str | None = None
    base_url: str | None = None
    model: str | None = None
    # None 表示「不修改密钥」；空字符串表示「清空密钥」
    api_key: str | None = None
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)
    max_tokens: int | None = Field(default=None, ge=64, le=32000)
    timeout_seconds: int | None = Field(default=None, ge=5, le=600)
    max_sample_events: int | None = Field(default=None, ge=0, le=50)
    system_prompt: str | None = None


class AIConfigOut(BaseModel):
    """AI 配置对外输出：密钥只回掩码，不回明文。"""

    model_config = ConfigDict(protected_namespaces=())

    enabled: bool
    provider: str
    provider_label: str
    base_url: str
    model: str
    api_key: str
    api_key_set: bool
    temperature: float
    max_tokens: int
    timeout_seconds: int
    max_sample_events: int
    system_prompt: str
    effective_base_url: str
    effective_model: str
    protocol: str
    ready: bool


class AITestRequest(BaseModel):

    model_config = ConfigDict(protected_namespaces=())

    provider: str | None = None
    base_url: str | None = None
    model: str | None = None
    api_key: str | None = None
    timeout_seconds: int | None = Field(default=None, ge=5, le=600)


class AIAnalysisResult(BaseModel):

    model_config = ConfigDict(protected_namespaces=())

    alert_id: str
    model: str
    content: str
    created_at: str
    operator: str = ""
    cached: bool = False




class FirewallConfigUpdate(BaseModel):

    enabled: bool | None = None
    provider: str | None = None
    dry_run: bool | None = None
    min_severity: str | None = None
    ban_seconds: int | None = Field(default=None, ge=60, le=2_592_000)
    trigger_rules: list[str] | None = None
    ignore_ips: str | None = None
    max_active_bans: int | None = Field(default=None, ge=1, le=10_000)
    max_bans_per_hour: int | None = Field(default=None, ge=1, le=6_000)


class FirewallBanRequest(BaseModel):

    ip: str = Field(min_length=1, max_length=64)
    hostname: str | None = Field(default=None, max_length=255)
    seconds: int | None = Field(default=None, ge=60, le=2_592_000)
    reason: str = Field(default="", max_length=200)


class AlertBanRequest(BaseModel):

    seconds: int | None = Field(default=None, ge=60, le=2_592_000)
    reason: str = Field(default="", max_length=200)


class GeoConfigUpdate(BaseModel):

    enabled: bool | None = None
    provider: str | None = Field(default=None, max_length=32)
    url_template: str | None = Field(default=None, max_length=500)
    api_key: str | None = Field(default=None, max_length=500)
    key_param: str | None = Field(default=None, max_length=64)
    field_country: str | None = Field(default=None, max_length=120)
    field_country_code: str | None = Field(default=None, max_length=120)
    field_city: str | None = Field(default=None, max_length=120)
    field_lat: str | None = Field(default=None, max_length=120)
    field_lon: str | None = Field(default=None, max_length=120)
    success_path: str | None = Field(default=None, max_length=120)
    success_value: str | None = Field(default=None, max_length=120)
    coord_order: str | None = Field(default=None, max_length=16)
    timeout_seconds: int | None = Field(default=None, ge=1, le=30)
    min_interval: float | None = Field(default=None, ge=0, le=60)
    cache_seconds: int | None = Field(default=None, ge=0, le=2_592_000)


class GeoConfigOut(BaseModel):
    """给前端的在线 IP 解析配置视图（密钥只回掩码）。"""

    enabled: bool
    provider: str
    provider_label: str
    url_template: str
    api_key: str
    api_key_set: bool
    key_param: str
    field_country: str
    field_country_code: str
    field_city: str
    field_lat: str
    field_lon: str
    success_path: str
    success_value: str
    coord_order: str
    timeout_seconds: int
    min_interval: float
    cache_seconds: int
    ready: bool


class GeoProviderItem(BaseModel):
    """在线解析接口预设（含默认字段映射）。"""

    name: str
    label: str
    url_template: str
    need_key: bool
    note: str
    fields: dict[str, str] = Field(default_factory=dict)
    coord_order: str = "latlon"
    key_param: str = ""
    success_path: str = ""
    success_value: str = ""


class GeoTestRequest(BaseModel):
    """测试解析入参：不传配置则使用已保存的配置。"""

    ip: str = Field(min_length=1, max_length=64)
    config: GeoConfigUpdate | None = None
    # 配置页测的是「在线接口」能否用，默认跳过本地离线库，否则常见 IP 会被离线库直接命中
    force_online: bool = True


class GeoTestResponse(BaseModel):

    ok: bool
    message: str
    geo: GeoInfo | None = None
    raw: dict | None = None
    url: str = ""
    # 本次结果来自哪个通道：online / offline，空串表示未解析成功
    source: str = ""




class Asset(BaseModel):
    """资产实体。"""

    id: str
    hostname: str
    display_name: str | None = None
    ip: str | None = None
    mac: str | None = None
    os: str | None = None
    asset_type: AssetType = "unknown"
    importance: int = 3
    owner: str | None = None
    department: str | None = None
    tags: list[str] = Field(default_factory=list)
    status: AssetStatus = "unknown"
    source: AssetSource = "manual"
    note: str | None = None
    first_seen: datetime
    last_seen: datetime
    created_at: datetime
    updated_at: datetime


class AssetCreate(BaseModel):

    hostname: str = Field(min_length=1, max_length=255)
    display_name: str | None = Field(default=None, max_length=255)
    ip: str | None = Field(default=None, max_length=64)
    mac: str | None = Field(default=None, max_length=64)
    os: str | None = Field(default=None, max_length=128)
    asset_type: AssetType = "unknown"
    importance: int = Field(default=3, ge=1, le=5)
    owner: str | None = Field(default=None, max_length=128)
    department: str | None = Field(default=None, max_length=128)
    tags: list[str] = Field(default_factory=list)
    status: AssetStatus = "unknown"
    note: str | None = Field(default=None, max_length=2000)


class AssetUpdate(BaseModel):

    hostname: str | None = Field(default=None, min_length=1, max_length=255)
    display_name: str | None = Field(default=None, max_length=255)
    ip: str | None = Field(default=None, max_length=64)
    mac: str | None = Field(default=None, max_length=64)
    os: str | None = Field(default=None, max_length=128)
    asset_type: AssetType | None = None
    importance: int | None = Field(default=None, ge=1, le=5)
    owner: str | None = Field(default=None, max_length=128)
    department: str | None = Field(default=None, max_length=128)
    tags: list[str] | None = None
    status: AssetStatus | None = None
    note: str | None = Field(default=None, max_length=2000)


class AssetBulkUpdate(BaseModel):

    ids: list[str] = Field(min_length=1, max_length=1000)
    asset_type: AssetType | None = None
    importance: int | None = Field(default=None, ge=1, le=5)
    owner: str | None = Field(default=None, max_length=128)
    department: str | None = Field(default=None, max_length=128)
    status: AssetStatus | None = None


class AssetList(BaseModel):

    total: int
    items: list[Asset]
    auto_discovery: bool = True


class AssetStats(BaseModel):

    total: int
    manual: int = 0
    auto: int = 0
    unannotated: int = 0
    by_type: dict[str, int] = Field(default_factory=dict)
    by_importance: dict[str, int] = Field(default_factory=dict)
    by_department: dict[str, int] = Field(default_factory=dict)
    by_status: dict[str, int] = Field(default_factory=dict)


class IgnoredHost(BaseModel):
    """永久忽略的主机名：删除资产后登记在此，后续采集不再自动重建。"""

    hostname: str
    note: str | None = None
    operator: str | None = None
    created_at: datetime


class IgnoredHostCreate(BaseModel):

    hostname: str = Field(min_length=1, max_length=255)
    note: str | None = Field(default=None, max_length=500)



AuditMethod = Literal["POST", "PUT", "PATCH", "DELETE"]


class AuditLog(BaseModel):

    id: int
    ts: datetime
    username: str | None = None
    action: str
    method: str
    path: str
    status: int
    domain: str | None = None
    detail: str | None = None
    ip: str | None = None
    user_agent: str | None = None


class AuditList(BaseModel):

    total: int
    items: list[AuditLog]



TicketStatus = Literal["open", "in_progress", "review", "closed"]
TicketPriority = Literal["critical", "high", "medium", "low"]


class TicketComment(BaseModel):
    """工单处置记录入参。"""

    content: str = Field(min_length=1, max_length=4000)


class TicketCreate(BaseModel):
    """新建工单入参；title 留空时由告警上下文生成。"""

    title: str | None = Field(default=None, max_length=255)
    description: str | None = Field(default=None, max_length=4000)
    alert_id: str | None = None
    host: str | None = None
    src_ip: str | None = None
    severity: Severity | None = None
    risk_score: float | None = None
    priority: TicketPriority | None = None
    assignee: str | None = Field(default=None, max_length=128)


class TicketUpdate(BaseModel):

    status: TicketStatus | None = None
    assignee: str | None = Field(default=None, max_length=128)
    priority: TicketPriority | None = None
    resolution: str | None = Field(default=None, max_length=4000)
    comment: str | None = Field(default=None, max_length=4000)


class TicketList(BaseModel):

    total: int
    items: list[dict[str, Any]]


class TicketStats(BaseModel):

    total: int
    by_status: dict[str, int]
    overdue: int
    by_assignee: dict[str, int]



IocType = Literal["ip", "domain", "url", "hash", "user_agent"]


class IocCreate(BaseModel):

    ioc_type: IocType
    value: str = Field(min_length=1, max_length=1024)
    threat: str = Field(default="unknown", max_length=32)
    severity: Severity = "medium"
    note: str | None = Field(default=None, max_length=1000)
    # TTL 天数；留空表示永久有效
    ttl_days: int | None = Field(default=None, ge=1, le=3650)


class IocBulkImport(BaseModel):

    items: list[IocCreate] = Field(min_length=1, max_length=5000)
    source: str | None = Field(default=None, max_length=128)


class IocList(BaseModel):

    total: int
    items: list[dict[str, Any]]


class IocStats(BaseModel):

    total: int
    active: int
    expired: int
    by_type: dict[str, int]
    by_threat: dict[str, int]
    top_hits: list[dict[str, Any]]



VulnStatus = Literal["discovered", "assessing", "fixing", "fixed", "verified", "ignored"]


class VulnCreate(BaseModel):

    title: str = Field(min_length=1, max_length=255)
    hostname: str | None = Field(default=None, max_length=255)
    cve_id: str | None = Field(default=None, max_length=64)
    description: str | None = Field(default=None, max_length=4000)
    # 留空时按 CVSS 分值自动推断（默认值不能写死成 medium，否则 CVSS 推断永远不生效）
    severity: Severity | None = None
    cvss: float = Field(default=0.0, ge=0, le=10)
    source: str | None = Field(default=None, max_length=64)
    solution: str | None = Field(default=None, max_length=2000)


class VulnUpdate(BaseModel):

    status: VulnStatus | None = None
    severity: Severity | None = None
    solution: str | None = Field(default=None, max_length=2000)
    hostname: str | None = Field(default=None, max_length=255)


class VulnBulkImport(BaseModel):

    items: list[VulnCreate] = Field(min_length=1, max_length=5000)
    source: str | None = Field(default=None, max_length=64)



class ComplianceRun(BaseModel):

    baseline: str | None = Field(default=None, max_length=64, description="留空表示全部基线")
    hours: int = Field(default=168, ge=1, le=8760)



class KbArticleCreate(BaseModel):

    title: str = Field(min_length=1, max_length=255)
    category: str = Field(default="其他", max_length=64)
    tags: list[str] = Field(default_factory=list)
    content: str = Field(min_length=1, max_length=50000)



class NotifyChannel(BaseModel):

    type: Literal["webhook", "email", "dingtalk", "wecom", "generic"]
    name: str = Field(min_length=1, max_length=64)
    enabled: bool = True
    url: str | None = Field(default=None, max_length=512)
    smtp_host: str | None = Field(default=None, max_length=255)
    smtp_port: int = Field(default=465, ge=1, le=65535)
    smtp_user: str | None = Field(default=None, max_length=255)
    smtp_password: str | None = Field(default=None, max_length=512)
    mail_to: str | None = Field(default=None, max_length=1024, description="多个收件人用逗号分隔")
    use_ssl: bool = True


class NotifyConfigUpdate(BaseModel):

    enabled: bool | None = None
    min_risk_level: Severity | None = None
    min_risk_score: float | None = Field(default=None, ge=0)
    # 静默期（秒）：同一规则同一主机在该时间内只通知一次
    silence_seconds: int | None = Field(default=None, ge=0, le=86400)
    channels: list[NotifyChannel] | None = None




class PlaybookSave(BaseModel):

    id: str = Field(min_length=2, max_length=64)
    name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=1000)
    enabled: bool = True
    trigger: dict[str, Any] = Field(default_factory=dict)
    actions: list[dict[str, Any]] = Field(default_factory=list, max_length=20)
    stop_on_error: bool = False
    dry_run: bool = False
    cooldown_seconds: int = Field(default=300, ge=0, le=86400)


class PlaybookRunRequest(BaseModel):

    alert_id: str = Field(min_length=1, max_length=128)



UserRole = Literal["admin", "operator", "viewer"]


class UserCreate(BaseModel):

    username: str = Field(min_length=2, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=8, max_length=128)
    role: UserRole = "operator"
    display_name: str | None = Field(default=None, max_length=64)
    email: str | None = Field(default=None, max_length=128)
    admin_ai: bool = False
    must_change_password: bool = True
    hosts: list[str] = Field(default_factory=list, max_length=500)


class UserUpdate(BaseModel):

    role: UserRole | None = None
    display_name: str | None = Field(default=None, max_length=64)
    email: str | None = Field(default=None, max_length=128)
    admin_ai: bool | None = None
    enabled: bool | None = None
    # 重置密码（可选）；填写后该账号原有令牌立即失效
    password: str | None = Field(default=None, min_length=8, max_length=128)
    hosts: list[str] | None = None


class UserInfo(BaseModel):

    username: str
    role: UserRole
    display_name: str | None = None
    email: str | None = None
    admin_ai: bool = False
    enabled: bool = True
    must_change_password: bool = False
    created_at: str = ""
    hosts: list[str] = Field(default_factory=list)


class UserList(BaseModel):

    items: list[UserInfo] = Field(default_factory=list)


