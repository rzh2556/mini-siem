"""全局配置模块：从环境变量 / .env 加载运行参数。"""
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """应用配置项，字段名不区分大小写，与 .env 中的键一一对应。"""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # ---------- 存储后端 ----------
    # sqlite（默认，零依赖、低负载）/ elasticsearch（功能全但吃内存）
    storage_backend: str = "sqlite"
    sqlite_path: str = "data/siem.db"

    # ---------- Elasticsearch ----------
    es_url: str = "http://localhost:9200"
    es_index_prefix: str = "siem"
    # 日志保留天数：SQLite 后端同样使用该值清理过期日志
    es_retention_days: int = 30

    # ---------- 前端静态资源 ----------
    # 非空且目录存在时，由后端直接托管前端构建产物（可省掉 nginx 容器）
    frontend_dist: str = ""

    # ---------- 管理后台账号与登录 ----------
    # 首次启动时创建的管理员账号；初始密码取 admin_password，
    # 未配置时随机生成并在启动日志中打印一次（首次登录强制修改）
    admin_username: str = "admin"
    admin_password: str = ""
    # JWT 签名密钥：留空则在首次启动时随机生成并持久化到系统库
    jwt_secret: str = ""
    # 登录令牌有效期（小时）
    token_expire_hours: int = 12
    # 账号密码等系统数据使用的独立 SQLite 库（与日志存储后端无关）
    system_db_path: str = "data/system.db"
    # 资产等安全运营业务数据使用的独立 SQLite 库：与 system.db 分开，
    # 避免资产增删改与登录鉴权争抢同一把库锁，也便于单独备份业务数据
    ops_db_path: str = "data/ops.db"

    # ---------- 服务 ----------
    agent_token: str = "change-me-agent-token"
    # 是否允许 Agent 自动采集上报；关闭后 /ingest 系列接口一律拒绝，
    # 只保留网页/API 手动上传日志（关闭状态可在后台热切换，无需重启）
    agent_ingest_enabled: bool = True
    api_token: str = ""
    log_level: str = "INFO"
    cors_origins: str = "*"

    # ---------- GeoIP ----------
    geoip_db_path: str = ""
    geoip_online_fallback: bool = True
    # 离线库加载成功时是否跳过在线解析（避免上传日志时逐个 IP 联网导致卡顿）
    geoip_offline_only: bool = False
    # 解析优先级：False=先查本地离线库、未命中再联网（默认）；True=先请求在线接口、失败再回退离线库
    geoip_prefer_online: bool = False

    # ---------- 规则 ----------
    rules_dir: str = "rules"
    rules_reload_interval: int = 60

    # ---------- 资产 ----------
    # 资产自动发现总开关：开启时日志里首次出现的主机名会自动建为资产
    # （status=unknown / importance=3 / asset_type=unknown，不做任何命名猜测）。
    # 关闭后只保留手工维护的资产，已在内存缓存中的主机名不再新增。
    asset_auto_discovery: bool = True

    # ---------- 风险量化 ----------
    # 时间衰减半衰期（小时）：告警风险分每过这么长时间减半
    risk_half_life_hours: float = 24.0
    # 威胁等级权重：留空使用引擎默认值（critical=10 / high=6 / medium=3 / low=1）
    risk_severity_weights: dict[str, float] = {}
    # 资产重要性权重（1~5）：留空使用默认值（0.5 / 0.8 / 1.0 / 1.5 / 2.0）
    risk_importance_weights: dict[str, float] = {}

    # ---------- 操作审计 ----------
    # 审计记录保留天数，超期由维护任务自动清理
    audit_retention_days: int = 180

    # ---------- 时间处理 ----------
    # 无时区信息的日志时间按该时区解释；规则 time_window 也按该时区判断。
    # 必须与日志产生主机的本地时区一致，否则时段类规则（如非工作时间登录）会反转。
    local_timezone: str = "Asia/Shanghai"

    # ---------- 文件上传 ----------
    # 单文件上传大小上限（MB）；Windows .evtx 安全日志通常较大，默认放宽到 200MB
    max_upload_mb: int = 200
    # 单文件最多解析的日志行/事件条数，防止超大文件拖垮服务
    max_upload_lines: int = 200_000

    # ---------- 告警降噪 ----------
    alert_cooldown: int = 300
    min_alert_severity: str = "low"
    ip_whitelist: str = "127.0.0.1,::1"
    ignore_internal_src: bool = False

    @property
    def cors_origin_list(self) -> list[str]:
        """把逗号分隔的 CORS 配置转成列表。"""
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def whitelist_ips(self) -> set[str]:
        """把逗号分隔的 IP 白名单转成集合。"""
        return {ip.strip() for ip in self.ip_whitelist.split(",") if ip.strip()}

    @property
    def log_index_pattern(self) -> str:
        """日志索引通配模式。"""
        return f"{self.es_index_prefix}-logs-*"

    @property
    def alert_index(self) -> str:
        """告警索引名。"""
        return f"{self.es_index_prefix}-alerts"


@lru_cache
def get_settings() -> Settings:
    """返回全局唯一的配置实例（带缓存）。"""
    return Settings()


settings = get_settings()
