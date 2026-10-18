"""数据模型定义：归一化日志事件、告警、规则以及 API 出入参。"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["low", "medium", "high", "critical"]
AlertStatus = Literal["open", "acknowledged", "closed"]
SourceType = Literal["nginx", "apache", "ssh", "windows", "syslog", "linux", "unknown"]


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
    """手动封禁入参。"""

    ip: str = Field(min_length=1, max_length=64)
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


