"""数据模型定义：归一化日志事件、告警、规则以及 API 出入参。"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["low", "medium", "high", "critical"]
AlertStatus = Literal["open", "acknowledged", "closed"]
# 日志来源类型：前 7 类是主机侧日志，后 4 类是网络与安全设备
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

# 资产类型：自动发现出来的资产一律为 unknown，不做任何基于主机名的猜测
AssetType = Literal["server", "terminal", "network", "security", "other", "unknown"]
AssetStatus = Literal["online", "offline", "unknown"]
# 资产来源：manual 手工录入 / auto 自动发现
AssetSource = Literal["manual", "auto"]


def utcnow() -> datetime:
    """返回带时区的当前 UTC 时间。"""
    return datetime.now(timezone.utc)


class GeoInfo(BaseModel):
    """IP 地理位置信息，用于攻击地图展示。"""

    country: str | None = None
    country_code: str | None = None
    city: str | None = None
    lat: float | None = None
    lon: float | None = None


class LogEvent(BaseModel):
    """归一化后的日志事件，所有采集源的日志都会被解析成该结构。"""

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
    """告警关联的原始日志样本（最多保留若干条）。"""

    timestamp: datetime
    host: str | None = None
    src_ip: str | None = None
    raw: str = ""


class IntelHitInfo(BaseModel):
    """告警创建时命中的一条威胁情报（落库保存，便于在告警中心展示）。"""

    ioc_type: str
    value: str
    threat: str = "unknown"
    # 命中时使用的风险分系数（c2 1.6 / malware 1.5 …）
    weight: float = 1.0


class Alert(BaseModel):
    """检测规则命中后生成的告警（同规则同分组会在冷却窗口内聚合成一条）。"""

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
    # 计算时使用的资产重要性（0 表示该主机尚未登记为资产）
    asset_importance: int = 0
    # 威胁情报命中记录（未命中时为空列表）
    intel_hits: list[IntelHitInfo] = Field(default_factory=list)

    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)


class RuleCondition(BaseModel):
    """单条匹配条件：针对某个归一化字段做正则/等值/包含判断。"""

    field: str = "raw"
    regex: str | None = None
    equals: Any | None = None
    contains: str | None = None
    not_contains: str | None = None
    in_: list[Any] | None = Field(default=None, alias="in")
    not_in: list[Any] | None = None
    gt: float | None = None
    lt: float | None = None

    model_config = {"populate_by_name": True}


class ThresholdConfig(BaseModel):
    """阈值/频率类规则配置：窗口内同分组命中次数达到 count 即告警。"""

    count: int = 5
    window: int = 300
    group_by: list[str] = Field(default_factory=lambda: ["src_ip"])


class TimeWindowConfig(BaseModel):
    """时间窗条件：用于识别非工作时间登录等场景。"""

    start: str = "08:00"
    end: str = "20:00"
    mode: Literal["inside", "outside"] = "outside"


class SuppressionConfig(BaseModel):
    """降噪配置：冷却窗口、IP 白名单等。"""

    cooldown: int | None = None
    ignore_ips: list[str] = Field(default_factory=list)
    ignore_internal: bool = False


class Rule(BaseModel):
    """检测规则定义，对应 rules/ 目录下的 YAML 文件。"""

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

    # 运行期统计字段
    enabled_source: str = "file"


# ---------------- API 出入参 ----------------


class IngestEvent(BaseModel):
    """Agent 上报的单条事件，fields 为结构化字段（如 Windows 事件日志）。"""

    raw: str = ""
    timestamp: datetime | None = None
    fields: dict[str, Any] = Field(default_factory=dict)


class IngestRequest(BaseModel):
    """Agent 批量上报请求体。"""

    host: str = "unknown"
    source_type: SourceType = "unknown"
    events: list[IngestEvent] = Field(default_factory=list)


class IngestResponse(BaseModel):
    """上报结果。"""

    accepted: int
    alerts: int


class RuleUpdate(BaseModel):
    """规则在线调整入参。"""

    enabled: bool | None = None
    severity: Severity | None = None
    threshold: ThresholdConfig | None = None


class SigmaImportRequest(BaseModel):
    """Sigma 规则 YAML 导入入参（支持 --- 分隔的多条文档）。"""

    content: str
    # 已存在的同 ID 自定义规则是否覆盖更新
    overwrite: bool = False


class SigmaImportItem(BaseModel):
    """单条 Sigma 文档的导入结果。"""

    title: str
    sigma_id: str = ""
    rule_ids: list[str] = Field(default_factory=list)
    severity: str = "medium"
    # imported 已导入 / skipped 因重复或内置冲突跳过 / error 转换失败
    status: str = "imported"
    warnings: list[str] = Field(default_factory=list)
    error: str = ""


class SigmaImportResponse(BaseModel):
    """Sigma 规则导入汇总结果。"""

    imported: int = 0
    skipped: int = 0
    failed: int = 0
    items: list[SigmaImportItem] = Field(default_factory=list)


class LoginRequest(BaseModel):
    """管理员登录入参。"""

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
    """修改密码入参。"""

    old_password: str
    new_password: str


class SettingsUpdate(BaseModel):
    """后台可修改的运行参数（全部可选，仅提交需要修改的键）。"""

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
    rules_reload_interval: int | None = Field(default=None, ge=5, le=3600)
    max_upload_mb: int | None = Field(default=None, ge=1, le=4096)
    max_upload_lines: int | None = Field(default=None, ge=10_000, le=2_000_000)
    asset_auto_discovery: bool | None = None
    # 风险量化参数：半衰期（小时）与各等级权重，改后只影响新产生的告警
    risk_half_life_hours: float | None = Field(default=None, ge=0.5, le=24 * 365)
    risk_severity_weights: dict[str, float] | None = None
    risk_importance_weights: dict[str, float] | None = None


class AlertUpdate(BaseModel):
    """告警状态更新入参。"""

    status: AlertStatus | None = None
    comment: str | None = None


class BulkAlertUpdate(BaseModel):
    """告警批量更新入参。"""

    ids: list[str]
    status: AlertStatus


class SearchResult(BaseModel):
    """通用分页查询结果。"""

    total: int
    items: list[dict[str, Any]]


class UploadPreviewItem(BaseModel):
    """上传文件解析结果的单条预览。"""

    timestamp: datetime
    src_ip: str | None = None
    user: str | None = None
    level: str = "info"
    message: str = ""
    matched: list[str] = Field(default_factory=list)


class UploadResult(BaseModel):
    """日志文件上传解析结果。"""

    batch_id: str
    filename: str
    source_type: str
    auto_detected: bool
    total_lines: int
    accepted: int
    skipped: int
    alerts: int
    # 是否因超过 max_upload_lines 而丢弃了尾部内容（为 True 时 dropped_lines > 0）
    truncated: bool = False
    dropped_lines: int = 0
    preview: list[UploadPreviewItem] = Field(default_factory=list)


class UploadBatchItem(BaseModel):
    """一次日志文件上传的批次记录。"""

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
    """上传批次分页列表。"""

    total: int
    items: list[UploadBatchItem] = Field(default_factory=list)


class DeleteResult(BaseModel):
    """删除操作的结果。"""

    deleted: int = 0


class BulkLogDelete(BaseModel):
    """批量删除日志入参：按日志 ID 列表删除。"""

    ids: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------- AI 分析


class AIProviderItem(BaseModel):
    """可选的大模型服务商预设，供前端下拉选择。"""

    key: str
    label: str
    base_url: str
    model: str
    protocol: str


class AIConfigUpdate(BaseModel):
    """AI 配置增量更新：只提交要改的字段，未提交的保持原值。"""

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
    """测试连通性入参：可携带尚未保存的配置。"""

    model_config = ConfigDict(protected_namespaces=())

    provider: str | None = None
    base_url: str | None = None
    model: str | None = None
    api_key: str | None = None
    timeout_seconds: int | None = Field(default=None, ge=5, le=600)


class AIAnalysisResult(BaseModel):
    """一次 AI 告警分析的返回结构。"""

    model_config = ConfigDict(protected_namespaces=())

    alert_id: str
    model: str
    content: str
    created_at: str
    operator: str = ""
    cached: bool = False


# ---------------------------------------------------------------- 防火墙封禁


class FirewallConfigUpdate(BaseModel):
    """防火墙联动配置增量更新：只提交要改的字段。"""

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
    """手动封禁入参（C/S 拆分后由目标主机的 Agent 执行）。"""

    ip: str = Field(min_length=1, max_length=64)
    # 执行封禁的主机（该主机上需有注册的 Agent）；服务端不再执行本机防火墙
    hostname: str | None = Field(default=None, max_length=255)
    seconds: int | None = Field(default=None, ge=60, le=2_592_000)
    reason: str = Field(default="", max_length=200)


class AlertBanRequest(BaseModel):
    """在告警详情页封禁源 IP 的入参（IP 取自告警本身）。"""

    seconds: int | None = Field(default=None, ge=60, le=2_592_000)
    reason: str = Field(default="", max_length=200)


class GeoConfigUpdate(BaseModel):
    """在线 IP 解析配置的增量更新（全部可选，未传表示不改）。"""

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
    """预设接口说明（含默认字段映射，便于前端切换时自动回填）。"""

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
    """测试解析入参：不传则使用当前已保存的配置。"""

    ip: str = Field(min_length=1, max_length=64)
    config: GeoConfigUpdate | None = None
    # 配置页测的是「在线接口」能否用，默认跳过本地离线库，否则常见 IP 会被离线库直接命中
    force_online: bool = True


class GeoTestResponse(BaseModel):
    """测试解析结果。"""

    ok: bool
    message: str
    geo: GeoInfo | None = None
    raw: dict | None = None
    url: str = ""
    # 本次结果来自哪个通道：online / offline，空串表示未解析成功
    source: str = ""


# ---------------- 资产 ----------------


class Asset(BaseModel):
    """资产对象：把日志里零散出现的 host 字符串升级为有属性的实体。

    自动发现只负责「登记」，不猜测任何属性——新建资产时 asset_type 恒为 unknown、
    importance 恒为中间值 3、status 恒为 unknown，其余字段留空等待人工补录。
    """

    id: str
    hostname: str
    display_name: str | None = None
    ip: str | None = None
    mac: str | None = None
    os: str | None = None
    asset_type: AssetType = "unknown"
    # 1~5，数值越大越重要；参与后续风险评分计算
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
    """手工新建资产：只有主机名必填，其余留空后由采集或人工补齐。"""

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
    """更新资产：只提交需要修改的字段（None 表示保持原值）。"""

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
    """批量标注：给选中的资产统一设置重要性 / 责任人 / 部门 / 类型 / 状态。"""

    ids: list[str] = Field(min_length=1, max_length=1000)
    asset_type: AssetType | None = None
    importance: int | None = Field(default=None, ge=1, le=5)
    owner: str | None = Field(default=None, max_length=128)
    department: str | None = Field(default=None, max_length=128)
    status: AssetStatus | None = None


class AssetList(BaseModel):
    """资产分页结果。"""

    total: int
    items: list[Asset]
    # 自动发现总开关的当前状态，前端据此展示「已暂停自动发现」提示
    auto_discovery: bool = True


class AssetStats(BaseModel):
    """资产统计：列表页顶部的汇总条与分布图。"""

    total: int
    # 按来源：手工录入 / 自动发现
    manual: int = 0
    auto: int = 0
    # 尚未补录任何属性的自动发现资产数量，用于提醒「有待标注」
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
    """新增忽略项。"""

    hostname: str = Field(min_length=1, max_length=255)
    note: str | None = Field(default=None, max_length=500)


# ---------------- 操作审计 ----------------

AuditMethod = Literal["POST", "PUT", "PATCH", "DELETE"]


class AuditLog(BaseModel):
    """一条操作审计记录。"""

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
    """审计分页结果。"""

    total: int
    items: list[AuditLog]


# ---------------- 工单 ----------------

TicketStatus = Literal["open", "in_progress", "review", "closed"]
TicketPriority = Literal["critical", "high", "medium", "low"]


class TicketComment(BaseModel):
    """工单处置记录入参。"""

    content: str = Field(min_length=1, max_length=4000)


class TicketCreate(BaseModel):
    """新建工单入参；title 可留空，由告警上下文自动生成。"""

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
    """更新工单入参（全部可选）。"""

    status: TicketStatus | None = None
    assignee: str | None = Field(default=None, max_length=128)
    priority: TicketPriority | None = None
    resolution: str | None = Field(default=None, max_length=4000)
    comment: str | None = Field(default=None, max_length=4000)


class TicketList(BaseModel):
    """工单分页结果。"""

    total: int
    items: list[dict[str, Any]]


class TicketStats(BaseModel):
    """工单统计。"""

    total: int
    by_status: dict[str, int]
    overdue: int
    by_assignee: dict[str, int]


# ---------------- 威胁情报 ----------------

IocType = Literal["ip", "domain", "url", "hash", "user_agent"]


class IocCreate(BaseModel):
    """新增 IOC 入参。"""

    ioc_type: IocType
    value: str = Field(min_length=1, max_length=1024)
    threat: str = Field(default="unknown", max_length=32)
    severity: Severity = "medium"
    note: str | None = Field(default=None, max_length=1000)
    # TTL 天数；留空表示永久有效
    ttl_days: int | None = Field(default=None, ge=1, le=3650)


class IocBulkImport(BaseModel):
    """批量导入入参。"""

    items: list[IocCreate] = Field(min_length=1, max_length=5000)
    source: str | None = Field(default=None, max_length=128)


class IocList(BaseModel):
    """IOC 分页结果。"""

    total: int
    items: list[dict[str, Any]]


class IocStats(BaseModel):
    """情报统计。"""

    total: int
    active: int
    expired: int
    by_type: dict[str, int]
    by_threat: dict[str, int]
    top_hits: list[dict[str, Any]]


# ---------------- 漏洞 ----------------

VulnStatus = Literal["discovered", "assessing", "fixing", "fixed", "verified", "ignored"]


class VulnCreate(BaseModel):
    """新增 / 导入漏洞。"""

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
    """更新漏洞状态与处置信息。"""

    status: VulnStatus | None = None
    severity: Severity | None = None
    solution: str | None = Field(default=None, max_length=2000)
    hostname: str | None = Field(default=None, max_length=255)


class VulnBulkImport(BaseModel):
    """批量导入漏洞（CSV / 扫描器导出）。"""

    items: list[VulnCreate] = Field(min_length=1, max_length=5000)
    source: str | None = Field(default=None, max_length=64)


# ---------------- 配置合规 ----------------

class ComplianceRun(BaseModel):
    """执行一次基线检查。"""

    baseline: str | None = Field(default=None, max_length=64, description="留空表示全部基线")
    hours: int = Field(default=168, ge=1, le=8760)


# ---------------- 安全知识库 ----------------

class KbArticleCreate(BaseModel):
    """知识库文章入参。"""

    title: str = Field(min_length=1, max_length=255)
    category: str = Field(default="其他", max_length=64)
    tags: list[str] = Field(default_factory=list)
    content: str = Field(min_length=1, max_length=50000)


# ---------------- 预警通知 ----------------

class NotifyChannel(BaseModel):
    """通知渠道配置。"""

    type: Literal["webhook", "email", "dingtalk", "wecom", "generic"]
    name: str = Field(min_length=1, max_length=64)
    enabled: bool = True
    # Webhook / IM 的地址
    url: str | None = Field(default=None, max_length=512)
    # 邮件相关
    smtp_host: str | None = Field(default=None, max_length=255)
    smtp_port: int = Field(default=465, ge=1, le=65535)
    smtp_user: str | None = Field(default=None, max_length=255)
    smtp_password: str | None = Field(default=None, max_length=512)
    mail_to: str | None = Field(default=None, max_length=1024, description="多个收件人用逗号分隔")
    use_ssl: bool = True


class NotifyConfigUpdate(BaseModel):
    """通知配置更新。"""

    enabled: bool | None = None
    # 触发通知的最低风险等级
    min_risk_level: Severity | None = None
    # 触发通知的最低风险分（0 表示不限制）
    min_risk_score: float | None = Field(default=None, ge=0)
    # 静默期（秒）：同一规则同一主机在该时间内只通知一次
    silence_seconds: int | None = Field(default=None, ge=0, le=86400)
    channels: list[NotifyChannel] | None = None


# ---------------- 自动化响应编排 ----------------


class PlaybookSave(BaseModel):
    """剧本保存入参。"""

    id: str = Field(min_length=2, max_length=64)
    name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=1000)
    enabled: bool = True
    # 触发条件：min_risk_level / min_risk_score / severity / rule_ids / hosts / only_realtime
    trigger: dict[str, Any] = Field(default_factory=dict)
    # 动作列表：[{type: ban_ip, seconds: 3600}, ...]
    actions: list[dict[str, Any]] = Field(default_factory=list, max_length=20)
    stop_on_error: bool = False
    dry_run: bool = False
    cooldown_seconds: int = Field(default=300, ge=0, le=86400)


class PlaybookRunRequest(BaseModel):
    """手动执行剧本入参。"""

    alert_id: str = Field(min_length=1, max_length=128)


# ---------------- 多用户与角色 ----------------

# 角色说明：
#   admin    管理员——全部权限，含系统设置、用户与主机分配
#   operator 处置人员——可查看/处置分配给自己负责的主机的数据（告警确认/关闭、建工单、封禁、AI 研判等）
#   viewer   只读观察者——只能查看分配给自己负责的主机的数据，不能做任何处置
UserRole = Literal["admin", "operator", "viewer"]


class UserCreate(BaseModel):
    """管理员创建账号入参。"""

    username: str = Field(min_length=2, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=8, max_length=128)
    role: UserRole = "operator"
    display_name: str | None = Field(default=None, max_length=64)
    # 邮箱：主机负责账号的邮箱会收到该主机的告警邮件（按负责主机路由）
    email: str | None = Field(default=None, max_length=128)
    # 是否允许该账号使用管理员配置的 AI API（仅管理员在用户管理中可设置）
    admin_ai: bool = False
    # 创建后是否要求首次登录改密（管理员下发初始密码时默认要求）
    must_change_password: bool = True
    # 分配给该账号负责的主机名（决定其数据可见范围；管理员不受此限制）
    hosts: list[str] = Field(default_factory=list, max_length=500)


class UserUpdate(BaseModel):
    """管理员修改账号入参（全部可选）。"""

    role: UserRole | None = None
    display_name: str | None = Field(default=None, max_length=64)
    email: str | None = Field(default=None, max_length=128)
    admin_ai: bool | None = None
    enabled: bool | None = None
    # 重置密码（可选）；填写后该账号原有令牌立即失效
    password: str | None = Field(default=None, min_length=8, max_length=128)
    hosts: list[str] | None = None


class UserInfo(BaseModel):
    """账号信息（不含密码哈希）。"""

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
    """账号列表。"""

    items: list[UserInfo] = Field(default_factory=list)


