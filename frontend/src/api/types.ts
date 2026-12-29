export type Severity = 'low' | 'medium' | 'high' | 'critical';

export type AlertStatus = 'open' | 'acknowledged' | 'closed';

export type SourceType =
  | 'nginx'
  | 'apache'
  | 'ssh'
  | 'windows'
  | 'syslog'
  | 'linux'
  | 'firewall'
  | 'ids'
  | 'vpn'
  | 'waf'
  | 'cef'
  | 'leef'
  | 'unknown';

export type RuleType = 'match' | 'threshold' | 'first_seen';

export interface HealthResponse {
  status: 'ok' | 'degraded';
  version: string;
  /** 发版号，完整 version 形如 1.1.0+a1b2c3d。 */
  base_version?: string;
  commit?: string;
  /** YYYY-MM-DD。 */
  commit_date?: string;
  /** sqlite 或 elasticsearch。 */
  backend: string;
  storage: boolean;
  rules_loaded: number;
  rules_enabled: number;
}

export interface NameCount {
  name: string;
  count: number;
}

export interface CountryCount {
  country_code: string;
  count: number;
}

export interface TopSrcIp {
  src_ip: string;
  count: number;
  country_code?: string | null;
  severity?: Severity | null;
}

export interface SeverityDistribution {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface OverviewResponse {
  hours: number;
  logs_total: number;
  alerts_total: number;
  open_alerts: number;
  severity_distribution: SeverityDistribution;
  top_rules: NameCount[];
  status_distribution: Partial<Record<AlertStatus, number>>;
  top_src_ips: TopSrcIp[];
  top_countries: CountryCount[];
  source_types: NameCount[];
  hosts: NameCount[];
}

export interface TimelinePoint {
  time: string;
  logs: number;
  alerts: number;
}

export interface TimelineResponse {
  interval: string;
  points: TimelinePoint[];
}

export interface GeoInfo {
  country?: string | null;
  country_code?: string | null;
  city?: string | null;
  lat?: number | null;
  lon?: number | null;
}

export interface GeoAttacker {
  src_ip: string;
  country?: string | null;
  country_code?: string | null;
  city?: string | null;
  lat?: number | null;
  lon?: number | null;
  count: number;
  severity: Severity;
  rules: string[];
  last_seen?: string | null;
  hosts: string[];
}

export interface GeoResponse {
  total: number;
  attackers: GeoAttacker[];
  updated_at: string;
}

export interface AttackerItem {
  src_ip: string;
  count: number;
  hosts: string[];
  rules: string[];
  country_code?: string | null;
  severity?: Severity | null;
  last_seen?: string | null;
}

export interface AttackersResponse {
  hours: number;
  items: AttackerItem[];
}

export interface AlertSample {
  timestamp: string;
  host?: string | null;
  src_ip?: string | null;
  raw: string;
}

export interface Alert {
  id?: string | null;
  rule_id: string;
  rule_name: string;
  severity: Severity;
  status: AlertStatus;
  first_seen: string;
  last_seen: string;
  count: number;
  group_key?: string | null;
  src_ip?: string | null;
  dst_ip?: string | null;
  host?: string | null;
  user?: string | null;
  description?: string | null;
  tags?: string[] | null;
  samples?: AlertSample[] | null;
  geo?: GeoInfo | null;
  ack_comment?: string | null;
  /** 威胁等级 × 资产重要性 × 时间衰减 × 次数。 */
  risk_score?: number | null;
  /** 按风险分划分，不一定等于规则声明的 severity。 */
  risk_level?: Severity | null;
  /** 0 表示该主机未登记为资产。 */
  asset_importance?: number | null;
  /** true 表示只进静默栏、不提醒。 */
  silenced?: boolean | null;
  silence_id?: string | null;
  silence_reason?: string | null;
  /** 只记录告警创建时命中的 IOC，之后命中不会追加。 */
  intel_hits?: IntelHitInfo[] | null;
  created_at?: string | null;
  updated_at?: string | null;
}

export interface IntelHitInfo {
  ioc_type: string;
  value: string;
  threat: string;
  weight: number;
}

export interface SilenceRule {
  id: string;
  rule_id: string;
  /** 为空表示不限。 */
  src_ip?: string | null;
  host?: string | null;
  user?: string | null;
  reason: string;
  created_at: string;
  created_by: string;
  /** null 表示长期有效。 */
  expires_at?: string | null;
  hit_count: number;
  last_hit_at?: string | null;
}

export interface LogEvent {
  id?: string | null;
  /** 文件上传时写入，Agent 直报为空。 */
  batch_id?: string | null;
  timestamp: string;
  host?: string | null;
  source_type?: SourceType | string | null;
  level?: string | null;
  src_ip?: string | null;
  dst_ip?: string | null;
  src_port?: number | null;
  dst_port?: number | null;
  user?: string | null;
  method?: string | null;
  url?: string | null;
  path?: string | null;
  query?: string | null;
  status_code?: number | null;
  user_agent?: string | null;
  event_id?: number | null;
  channel?: string | null;
  process?: string | null;
  command?: string | null;
  message?: string | null;
  raw?: string | null;
  tags?: string[] | null;
  matched_rules?: string[] | null;
  geo?: GeoInfo | null;
}

export interface PageResult<T> {
  total: number;
  items: T[];
}

export interface LogFilters {
  source_types: string[];
  hosts: string[];
  levels: string[];
}

export interface RuleCondition {
  field: string;
  regex?: string | null;
  equals?: unknown;
  contains?: string | null;
  /** 大小写不敏感。 */
  not_contains?: string | null;
  in?: unknown[] | null;
  not_in?: unknown[] | null;
  gt?: number | null;
  gte?: number | null;
  lt?: number | null;
  lte?: number | null;
}

export interface ThresholdConfig {
  count: number;
  window: number;
  group_by: string[];
}

export interface TimeWindowConfig {
  start: string;
  end: string;
  mode: 'inside' | 'outside';
}

export interface SuppressionConfig {
  cooldown?: number | null;
  ignore_ips?: string[];
  ignore_internal?: boolean;
}

export interface Rule {
  id: string;
  name: string;
  description?: string | null;
  severity: Severity;
  type: RuleType;
  enabled: boolean;
  log_types: string[];
  tags: string[];
  all_of: RuleCondition[];
  any_of: RuleCondition[];
  time_window?: TimeWindowConfig | null;
  threshold?: ThresholdConfig | null;
  first_seen_field?: string | null;
  first_seen_lookback?: number | null;
  suppression?: SuppressionConfig | null;
  enabled_source?: string | null;
  /** 仅自定义规则可删除或整体修改。 */
  managed?: boolean;
}

export interface RulesResponse {
  total: number;
  enabled: number;
  items: Rule[];
}

export interface RuleUpdatePayload {
  enabled?: boolean;
  severity?: Severity;
  threshold?: ThresholdConfig;
}

/** managed 等运行期字段会被后端忽略。 */
export type RuleSavePayload = Rule;

export interface SigmaImportItem {
  title: string;
  sigma_id?: string | null;
  rule_ids?: string[] | null;
  severity?: string | null;
  /** skipped 表示重复或与内置规则冲突。 */
  status: 'imported' | 'skipped' | 'error';
  warnings?: string[] | null;
  error?: string | null;
  /** 批量导入时该结果来自哪个文件（文件名）。 */
  source?: string | null;
}

export interface SigmaImportResponse {
  imported: number;
  skipped: number;
  failed: number;
  items: SigmaImportItem[];
}

export type UserRole = 'admin' | 'operator' | 'viewer';

export interface AdminUserInfo {
  username: string;
  role: UserRole;
  display_name?: string | null;
  /** 负责主机的告警邮件也会发给该账号。 */
  email?: string | null;
  /** 仅管理员在用户管理中可设置，决定未配置个人 API 时能否使用管理员 AI。 */
  admin_ai?: boolean;
  enabled: boolean;
  must_change_password: boolean;
  created_at: string;
  hosts: string[];
}

export interface UserCreatePayload {
  username: string;
  password: string;
  role: UserRole;
  display_name?: string | null;
  email?: string | null;
  admin_ai?: boolean;
  must_change_password?: boolean;
  hosts?: string[];
}

export interface UserUpdatePayload {
  role?: UserRole;
  display_name?: string | null;
  email?: string | null;
  admin_ai?: boolean;
  enabled?: boolean;
  password?: string;
  hosts?: string[];
}

export interface LoginRequest {
  username: string;
  password: string;
}

export interface LoginResponse {
  access_token: string;
  token_type: string;
  expires_at: string;
  username: string;
  /** 为 true 时前端必须进入改密流程。 */
  must_change_password: boolean;
  role?: UserRole;
  display_name?: string | null;
}

export interface CurrentUser {
  username: string;
  /** 为 true 时后端除改密外的接口一律返回 403。 */
  must_change_password: boolean;
  role?: UserRole;
  display_name?: string | null;
  /** 管理员不受限，此处为空或未返回。 */
  hosts?: string[] | null;
}

export interface ChangePasswordRequest {
  old_password: string;
  new_password: string;
}

/** 改密递增 token_version 使旧 JWT 立即失效，前端必须保存响应里的新令牌。 */
export interface ChangePasswordResponse {
  message: string;
  access_token: string;
  expires_at: string;
  username: string;
  must_change_password: boolean;
}

export interface EditableSettings {
  es_retention_days: number;
  alert_cooldown: number;
  min_alert_severity: Severity;
  ip_whitelist: string;
  ignore_internal_src: boolean;
  geoip_online_fallback: boolean;
  /** 离线库可用时跳过在线解析。 */
  geoip_offline_only: boolean;
  /** true 优先在线接口，false 优先本地离线库。 */
  geoip_prefer_online: boolean;
  geoip_db_path: string;
  log_level: string;
  cors_origins: string;
  api_token: string;
  agent_token: string;
  /** 关闭后采集接口拒绝所有 Agent 上报；手动上传不受影响。 */
  agent_ingest_enabled: boolean;
  rules_reload_interval: number;
  /** 单位 MB。 */
  max_upload_mb: number;
  /** 超出行数上限的日志会被丢弃。 */
  max_upload_lines: number;
  /** 关闭后，日志里新出现的主机名不再自动建资产。 */
  asset_auto_discovery: boolean;
}

export interface ReadOnlySettings {
  storage_backend: string;
  sqlite_path: string;
  es_url: string;
  frontend_dist: string;
  rules_dir: string;
  system_db_path: string;
  admin_username: string;
  token_expire_hours: number;
}

export interface SettingsResponse {
  editable: EditableSettings;
  read_only: ReadOnlySettings;
  restart_required_keys: string[];
}

export interface SettingsSaveResponse {
  message: string;
  restart_required: boolean;
  editable: EditableSettings;
}

export interface SystemInfo {
  version: string;
  base_version?: string;
  /** 无 git 环境时为空。 */
  commit?: string;
  /** YYYY-MM-DD。 */
  commit_date?: string;
  dirty?: boolean;
  hostname: string;
  platform: string;
  python: string;
  backend: string;
  storage_ok: boolean;
  rules_loaded: number;
  rules_enabled: number;
  uptime_seconds: number;
  business_db_bytes: number;
  system_db_bytes: number;
  server_time: string;
}

/** 加密上报（数字信封）配置与公钥 */
export interface IngestEncryptionInfo {
  enabled: boolean;
  algorithm: string;
  version: number;
  kid: string;
  public_key_pem: string;
  private_key_path: string;
  stats: IngestEncryptionStats;
}

export interface IngestEncryptionStats {
  days: number;
  total: number;
  ok: number;
  failed: number;
  cipher_mismatch: number;
  plain_mismatch: number;
  events: number;
}

/** 一次加密上报信封的四份哈希与校验结果 */
export interface IngestEnvelopeRecord {
  id: number;
  received_at: string;
  agent_id: string;
  kid: string;
  nonce_id: string;
  ts: number;
  h_plain: string;
  h_cipher: string;
  h_recv: string;
  h_dec: string;
  cipher_hash_ok: number;
  plain_hash_ok: number;
  accepted: number;
  alerts: number;
  status: string;
  error: string;
}

export type AlertSortField = 'last_seen' | 'first_seen' | 'count' | 'risk_score';

export interface AlertQuery {
  status?: AlertStatus | string;
  severity?: Severity | string;
  rule_id?: string;
  src_ip?: string;
  host?: string;
  user?: string;
  keyword?: string;
  from?: string;
  to?: string;
  page?: number;
  size?: number;
  /** 默认为 last_seen。 */
  sort?: AlertSortField;
  order?: 'asc' | 'desc';
  min_risk?: number;
  /** 必须显式传 false 看正常告警；不传时后端不会按正常告警过滤。 */
  silenced?: boolean;
}

export interface UploadPreviewItem {
  timestamp?: string;
  src_ip?: string | null;
  user?: string | null;
  level?: string;
  message?: string;
  matched?: string[];
}

export interface UploadResult {
  /** 用于按批次删除该批日志。 */
  batch_id: string;
  filename: string;
  source_type: string;
  auto_detected: boolean;
  total_lines: number;
  accepted: number;
  /** 空行与解析失败的行。 */
  skipped: number;
  /** 是否因超出上传行数上限而丢弃文件尾部的行。 */
  truncated: boolean;
  dropped_lines: number;
  alerts: number;
  preview: UploadPreviewItem[];
}

export interface UploadBatchItem {
  batch_id: string;
  filename?: string | null;
  host?: string | null;
  source_type?: string | null;
  total: number;
  accepted: number;
  alerts: number;
  size_bytes: number;
  note?: string | null;
  created_at?: string | null;
  /** 当前库中该批次的日志条数，会因单条删除而减少。 */
  current: number;
}

export interface UploadBatchList {
  total: number;
  items: UploadBatchItem[];
}

export interface DeleteResult {
  deleted: number;
  message?: string;
}

export interface LogQuery {
  q?: string;
  source_type?: string;
  host?: string;
  src_ip?: string;
  user?: string;
  level?: string;
  status_code?: number | string;
  matched_rule?: string;
  from?: string;
  to?: string;
  sort?: string;
  order?: 'asc' | 'desc';
  page?: number;
  size?: number;
}

export interface AIProvider {
  key: string;
  label: string;
  base_url: string;
  model: string;
  protocol: string;
}

/** api_key 只返回掩码，不回明文。 */
export interface AIConfig {
  enabled: boolean;
  provider: string;
  provider_label: string;
  base_url: string;
  model: string;
  /** 掩码后的密钥；未配置时为空串。 */
  api_key: string;
  api_key_set: boolean;
  temperature: number;
  max_tokens: number;
  timeout_seconds: number;
  max_sample_events: number;
  system_prompt: string;
  effective_base_url: string;
  effective_model: string;
  protocol: string;
  /** 配置完整且已启用时为 true。 */
  ready: boolean;
}

export interface AIConfigResponse {
  config: AIConfig;
  providers: AIProvider[];
}

export interface AIConfigSaveResponse {
  message: string;
  config: AIConfig;
}

export interface MyAIConfigResponse {
  config: AIConfig;
  /** 管理员账号恒为 true。 */
  can_use_admin_ai: boolean;
  providers: AIProvider[];
}

export interface MyAIConfigSaveResponse {
  message: string;
  config: AIConfig;
  can_use_admin_ai: boolean;
}

export interface AITestResponse {
  ok: boolean;
  elapsed_seconds: number;
  model: string;
  reply: string;
  message: string;
}

export interface AIAnalysisResult {
  alert_id: string;
  model: string;
  content: string;
  created_at: string;
  operator: string;
  /** true 表示复用 10 分钟内的历史结果，未调用模型。 */
  cached: boolean;
}

export interface AIAnalysisHistory {
  alert_id: string;
  latest: Omit<AIAnalysisResult, 'alert_id' | 'cached'> | null;
  history: Omit<AIAnalysisResult, 'alert_id' | 'cached'>[];
}

/** 自动封禁只对实时采集产生的新告警生效。 */
export interface FirewallConfig {
  enabled: boolean;
  /** 遗留字段，封禁改由主机上的 Agent 执行。 */
  provider?: string;
  /** true 时只记录、不下发指令。 */
  dry_run: boolean;
  /** 低于该等级的告警不封禁。 */
  min_severity: Severity;
  /** 封禁时长（秒）。 */
  ban_seconds: number;
  /** 只对这些规则生效，空表示全部。 */
  trigger_rules: string[];
  /** 不封禁的 IP，逗号分隔。 */
  ignore_ips: string;
  max_active_bans: number;
  max_bans_per_hour: number;
}

/** 运行在被监控主机上，在本机执行防火墙命令。 */
export interface AgentInfo {
  agent_id: string;
  hostname: string;
  version: string;
  platform: string;
  capabilities: string[];
  firewalls: string[];
  /** 以 root / 管理员权限运行时才能执行封禁。 */
  privileged: boolean;
  ip?: string;
  last_seen: string;
  registered_at?: string;
  /** 由后端按最后心跳计算，90 秒内有心跳即在线。 */
  online?: boolean;
  /** 该主机负责人配置的防火墙实现（auto 表示走全局默认）。 */
  host_provider?: string;
  /** 心跳携带的资产与监听端口信息（Agent 每 30 秒刷新）。 */
  assets?: {
    hostname?: string;
    ips?: string[];
    mac?: string;
    os?: string;
    kernel?: string;
    machine?: string;
    uptime_seconds?: number;
    ports?: number[];
    collected_at?: string;
  };
  config?: Record<string, unknown>;
  config_version?: number;
}

export interface AgentCommandInfo {
  id: string;
  agent_id: string;
  hostname: string;
  action: string;
  params: Record<string, unknown>;
  status: 'pending' | 'delivered' | 'done' | 'failed';
  result?: Record<string, unknown> | null;
  issued_by?: string | null;
  issued_at: string;
  dispatched_at?: string | null;
  done_at?: string | null;
}

/** hostname 标识执行封禁的主机，旧记录可能为空。 */
export interface FirewallBanRow {
  id?: number;
  ip: string;
  hostname?: string;
  agent_id?: string;
  command_id?: string;
  rule_id?: string | null;
  alert_id?: string | null;
  reason?: string;
  provider?: string;
  /** auto 为告警自动封禁，manual 为手动封禁。 */
  operator?: string;
  dry_run?: boolean;
  created_at?: string;
  expires_at?: string | null;
  removed_at?: string | null;
  remove_reason?: string | null;
  /** 永久或 YYYY-MM-DD HH:MM:SS。 */
  expires_at_text?: string;
  created_at_text?: string;
}

export interface FirewallStatus {
  config: FirewallConfig;
  enabled: boolean;
  dry_run: boolean;
  agents: AgentInfo[];
  /** 是否有在线且具备防火墙能力的 Agent。 */
  available: boolean;
}

export interface FirewallResponse extends FirewallStatus {
  bans: FirewallBanRow[];
  history: FirewallBanRow[];
}

/** 返回各 Agent 的防火墙能力。 */
export interface FirewallDetectResponse {
  providers: Array<{
    name: string;
    hostname: string;
    available: boolean;
    firewalls: string[];
    online: boolean;
  }>;
  available: string[];
  message: string;
}

/** hostname 指定执行封禁的目标主机。 */
export interface FirewallBanRequest {
  ip: string;
  hostname: string;
  seconds?: number;
  reason?: string;
}

export interface FirewallBanResponse {
  message: string;
  command_id?: string;
  ban: FirewallBanRow;
}

export interface FirewallBansResponse {
  active: FirewallBanRow[];
  history: FirewallBanRow[];
  provider: string;
}

export interface AgentListResponse {
  total: number;
  items: AgentInfo[];
}

export interface AgentCommandsResponse {
  total: number;
  items: AgentCommandInfo[];
}

export interface AlertFirewallState {
  src_ip: string;
  banned: boolean;
  ban: FirewallBanRow | null;
  enabled: boolean;
  /** 手动封禁不受演练模式影响。 */
  dry_run: boolean;
  provider_label: string;
  available: boolean;
}

export interface AlertBanRequest {
  seconds?: number;
  reason?: string;
}

export interface AlertBanResponse {
  message: string;
  ban: FirewallBanRow;
}

export interface GeoProvider {
  name: string;
  label: string;
  url_template: string;
  need_key: boolean;
  note: string;
  /** 切换服务商时用预设的字段映射回填 */
  fields: Record<string, string>;
  coord_order: 'latlon' | 'lonlat';
  key_param: string;
  success_path: string;
  success_value: string;
}

/** api_key 只返回掩码。 */
export interface GeoConfig {
  enabled: boolean;
  provider: string;
  provider_label: string;
  url_template: string;
  api_key: string;
  api_key_set: boolean;
  key_param: string;
  field_country: string;
  field_country_code: string;
  field_city: string;
  field_lat: string;
  field_lon: string;
  success_path: string;
  success_value: string;
  coord_order: 'latlon' | 'lonlat';
  timeout_seconds: number;
  min_interval: number;
  cache_seconds: number;
  ready: boolean;
}

export interface GeoConfigResponse {
  config: GeoConfig;
  providers: GeoProvider[];
  /** 离线 mmdb 是否加载成功。 */
  offline_loaded: boolean;
  offline_db: string;
  online_fallback: boolean;
  cache_size: number;
  last_error: string;
}

export interface GeoConfigSaveResponse {
  message: string;
  config: GeoConfig;
}

export interface GeoConfigUpdate {
  enabled?: boolean;
  provider?: string;
  url_template?: string;
  api_key?: string;
  key_param?: string;
  field_country?: string;
  field_country_code?: string;
  field_city?: string;
  field_lat?: string;
  field_lon?: string;
  success_path?: string;
  success_value?: string;
  coord_order?: 'latlon' | 'lonlat';
  timeout_seconds?: number;
  min_interval?: number;
  cache_seconds?: number;
}

export interface GeoTestRequest {
  ip: string;
  config?: GeoConfigUpdate;
  /** true 时跳过本地离线库，直接请求在线接口。 */
  force_online?: boolean;
}

export interface GeoTestResponse {
  ok: boolean;
  message: string;
  geo: GeoInfo | null;
  raw: Record<string, unknown> | null;
  url: string;
  /** online 或 offline，空串表示未解析成功。 */
  source: string;
}

export interface RiskAlertItem {
  id: string;
  rule_name?: string | null;
  severity?: Severity | null;
  risk_score: number;
  risk_level?: Severity | null;
  host?: string | null;
  src_ip?: string | null;
  count: number;
  last_seen?: string | null;
}

export interface RiskAssetItem {
  host: string;
  risk: number;
  alerts: number;
  severity?: Severity | null;
  last_seen?: string | null;
}

export interface RiskOverview {
  hours: number;
  /** 0~100，越高越安全。 */
  safety_score: number;
  /** 只统计窗口内未关闭的告警。 */
  total_risk: number;
  active_alerts: number;
  risk_levels: Record<Severity, number>;
  top_alerts: RiskAlertItem[];
  top_assets: RiskAssetItem[];
  params: {
    half_life_hours: number;
    severity_weights: Record<string, number>;
    importance_weights: Record<string, number>;
  };
}

/** 自动发现的资产一律为 unknown，不按主机名猜测类型。 */
export type AssetType = 'server' | 'terminal' | 'network' | 'security' | 'other' | 'unknown';

export type AssetStatus = 'online' | 'offline' | 'unknown';

export type AssetSource = 'manual' | 'auto';

export interface Asset {
  id: string;
  hostname: string;
  display_name?: string | null;
  ip?: string | null;
  mac?: string | null;
  os?: string | null;
  asset_type: AssetType;
  /** 1~5，参与风险评分，数值越大越重要。 */
  importance: number;
  owner?: string | null;
  department?: string | null;
  tags: string[];
  status: AssetStatus;
  source: AssetSource;
  note?: string | null;
  first_seen: string;
  last_seen: string;
  created_at: string;
  updated_at: string;
}

export interface AssetQuery {
  page?: number;
  size?: number;
  keyword?: string;
  importance?: number;
  asset_type?: AssetType;
  department?: string;
  status?: AssetStatus;
  source?: AssetSource;
  sort?: string;
  order?: 'asc' | 'desc';
}

export interface AssetListResult {
  total: number;
  items: Asset[];
  /** 自动发现总开关的当前状态。 */
  auto_discovery: boolean;
}

export interface AssetStats {
  total: number;
  manual: number;
  auto: number;
  /** 自动发现但尚未补录属性的资产数。 */
  unannotated: number;
  by_type: Record<string, number>;
  by_importance: Record<string, number>;
  by_department: Record<string, number>;
  by_status: Record<string, number>;
}

export interface AssetCreatePayload {
  hostname: string;
  display_name?: string;
  ip?: string;
  mac?: string;
  os?: string;
  asset_type?: AssetType;
  importance?: number;
  owner?: string;
  department?: string;
  tags?: string[];
  status?: AssetStatus;
  note?: string;
}

/** 只传需要修改的字段。 */
export type AssetUpdatePayload = Partial<AssetCreatePayload>;

export interface AssetBulkUpdatePayload {
  ids: string[];
  asset_type?: AssetType;
  importance?: number;
  owner?: string;
  department?: string;
  status?: AssetStatus;
}

export interface IgnoredHost {
  hostname: string;
  note?: string | null;
  operator?: string | null;
  created_at: string;
}

export interface AssetAlertItem {
  id: string;
  rule_name?: string | null;
  severity?: Severity | null;
  status?: AlertStatus | null;
  count: number;
  src_ip?: string | null;
  last_seen?: string | null;
}

export interface AssetAlertListResult {
  total: number;
  items: AssetAlertItem[];
}

export interface AssetTrendResponse {
  hours: number;
  interval: string;
  hostname: string;
  points: Array<{ time: string; logs: number; alerts: number }>;
}

/** 各字段按 type 对应一个动作的配置。 */
export interface PlaybookAction {
  type: string;
  // ban_ip
  seconds?: number;
  // create_ticket
  priority?: string;
  // create_ticket
  assignee?: string;
  // tag_alert
  tags?: string[];
  // webhook
  url?: string;
  // close_alert
  comment?: string;
}

export interface PlaybookTrigger {
  min_risk_level?: Severity;
  min_risk_score?: number;
  severity?: Severity[];
  rule_ids?: string[];
  hosts?: string[];
  only_realtime?: boolean;
}

export interface Playbook {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  trigger: PlaybookTrigger;
  actions: PlaybookAction[];
  stop_on_error: boolean;
  dry_run: boolean;
  cooldown_seconds: number;
  created_at: string;
  updated_at: string;
}

export interface PlaybookSavePayload {
  id: string;
  name: string;
  description?: string;
  enabled?: boolean;
  trigger?: PlaybookTrigger;
  actions?: PlaybookAction[];
  stop_on_error?: boolean;
  dry_run?: boolean;
  cooldown_seconds?: number;
}

export interface PlaybookActionResult {
  index: number;
  type: string;
  status: 'success' | 'failed' | 'skipped' | 'dry_run';
  message?: string;
  target?: string;
}

export interface PlaybookRun {
  id: string;
  playbook_id: string;
  playbook_name: string;
  alert_id?: string | null;
  rule_name?: string | null;
  host?: string | null;
  src_ip?: string | null;
  risk_level?: string | null;
  risk_score?: number | null;
  trigger_reason: string;
  dry_run: boolean;
  started_at: string;
  finished_at: string;
  results: PlaybookActionResult[];
  succeeded: number;
  failed: number;
}

export interface ForecastSeries {
  available: boolean;
  reason?: string;
  slope: number;
  points: number[];
  lower: number[];
  upper: number[];
  residual_std?: number;
  trend?: string;
}

export interface ForecastResponse {
  hours: number;
  interval: string;
  points: Array<{ time: string; logs: number; alerts: number }>;
  available: boolean;
  steps: number;
  interval_minutes: number;
  alerts: ForecastSeries;
  logs: ForecastSeries;
  future_times: string[];
  anomalies: Array<{ index: number; time?: string; value: number; z_score: number; message: string }>;
  comparison: {
    current: number;
    previous: number;
    change_percent: number;
    significant: boolean;
    direction: 'up' | 'down' | 'flat';
  };
  note: string;
}

export interface AnomalyResponse {
  hours: number;
  scanned: number;
  login_events: number;
  baseline: {
    available: boolean;
    reason?: string;
    samples?: number;
    hourly_mean?: number;
    hourly_std?: number;
    users?: Array<{ user: string; active_hours: number; sources: number }>;
    built_at?: string;
  };
  note: string;
}

export interface AuditLog {
  id: number;
  ts: string;
  username?: string | null;
  action: string;
  method: string;
  path: string;
  status: number;
  domain?: string | null;
  detail?: string | null;
  ip?: string | null;
  user_agent?: string | null;
}

export interface AuditListResult {
  total: number;
  items: AuditLog[];
}

export type TicketStatus = 'open' | 'in_progress' | 'review' | 'closed';

export type TicketPriority = 'critical' | 'high' | 'medium' | 'low';

export interface TicketCommentItem {
  id: number;
  ticket_id: number;
  author?: string | null;
  action: string;
  content: string;
  created_at: string;
}

export interface Ticket {
  id: string;
  alert_id?: string | null;
  title: string;
  description?: string | null;
  host?: string | null;
  src_ip?: string | null;
  severity?: Severity | null;
  risk_score: number;
  priority: TicketPriority;
  status: TicketStatus;
  assignee?: string | null;
  creator?: string | null;
  sla_deadline?: string | null;
  resolution?: string | null;
  created_at: string;
  updated_at: string;
  closed_at?: string | null;
  overdue?: boolean;
  comments?: TicketCommentItem[];
}

export interface TicketStats {
  total: number;
  by_status: Record<string, number>;
  overdue: number;
  by_assignee: Record<string, number>;
}

/** 带 alert_id 时，未填的上下文由后端从告警补齐。 */
export interface TicketCreatePayload {
  title?: string;
  description?: string;
  alert_id?: string;
  host?: string;
  src_ip?: string;
  severity?: Severity;
  risk_score?: number;
  priority?: TicketPriority;
  assignee?: string;
}

export interface TicketUpdatePayload {
  status?: TicketStatus;
  assignee?: string;
  priority?: TicketPriority;
  resolution?: string;
  comment?: string;
}

export interface AttackChain {
  src_ip: string;
  stages: string[];
  stage_labels: string[];
  depth: number;
  hosts: string[];
  rules: string[];
  rule_count: number;
  alert_count: number;
  total_risk: number;
  start: string;
  end: string;
  duration_minutes: number;
  window_minutes: number;
  advanced: boolean;
  impact?: ImpactScope;
  compromised?: CompromisedAsset[];
  steps?: AttackStep[];
}

export interface AttackStep {
  step: number;
  time?: string | null;
  host?: string | null;
  rule_name?: string | null;
  stage: string;
  stage_label: string;
  severity?: Severity | null;
  risk_score: number;
  count: number;
}

export interface ImpactScope {
  src_ip: string;
  affected_hosts: string[];
  affected_count: number;
  rules: string[];
  stages: string[];
  stage_labels: string[];
  high_risk_alerts: number;
  total_risk: number;
  advanced: boolean;
}

export interface CompromisedAsset {
  host: string;
  reasons: string[];
  risk: number;
  sources?: string[];
  first_time?: string | null;
}

export interface ChainListResult {
  hours: number;
  window_minutes: number;
  scanned: number;
  total: number;
  items: AttackChain[];
}

export type IocType = 'ip' | 'domain' | 'url' | 'hash' | 'user_agent';

export interface Ioc {
  id: number;
  ioc_type: IocType;
  value: string;
  threat: string;
  severity: Severity;
  source?: string | null;
  note?: string | null;
  hits: number;
  last_hit?: string | null;
  expires_at?: string | null;
  created_at: string;
}

export interface IntelStats {
  total: number;
  active: number;
  expired: number;
  by_type: Record<string, number>;
  by_threat: Record<string, number>;
  top_hits: Array<{ value: string; ioc_type: string; threat: string; hits: number; last_hit?: string }>;
}

export type VulnStatus = 'discovered' | 'assessing' | 'fixing' | 'fixed' | 'verified' | 'ignored';

export interface Vulnerability {
  id: string;
  hostname?: string | null;
  cve_id?: string | null;
  title: string;
  description?: string | null;
  severity: Severity;
  cvss: number;
  status: VulnStatus;
  source?: string | null;
  solution?: string | null;
  discovered_at: string;
  updated_at: string;
  fixed_at?: string | null;
  verified_at?: string | null;
}

export interface VulnStats {
  total: number;
  by_status: Record<string, number>;
  by_severity: Record<string, number>;
  by_host: Array<{ hostname: string; count: number }>;
  overdue: number;
  overdue_days: number;
}

export interface ComplianceResult {
  baseline: string;
  item_id: string;
  title: string;
  hostname?: string | null;
  status: 'pass' | 'fail' | 'unknown';
  detail?: string | null;
  checked_at?: string;
}

export interface ComplianceBaseline {
  key: string;
  name: string;
  items: Array<{ item_id: string; title: string; description: string }>;
}

export interface ComplianceStats {
  total: number;
  passed: number;
  failed: number;
  unknown: number;
  pass_rate: number;
  by_baseline: Record<string, Record<string, number>>;
  by_item: Array<{ item_id: string; title: string; pass: number; fail: number; unknown: number }>;
}

/** 列表接口只返回 excerpt，完整正文需查询详情。 */
export interface KbArticle {
  id: string;
  title: string;
  category: string;
  tags: string[];
  content?: string;
  excerpt?: string;
  author?: string | null;
  source: string;
  created_at: string;
  updated_at: string;
}

export interface NotifyChannel {
  type: 'webhook' | 'email' | 'dingtalk' | 'wecom' | 'generic';
  name: string;
  enabled: boolean;
  url?: string;
  smtp_host?: string;
  smtp_port?: number;
  smtp_user?: string;
  smtp_password?: string;
  mail_to?: string;
  use_ssl?: boolean;
}

export interface NotifyResponse {
  config: {
    enabled: boolean;
    min_risk_level: Severity;
    min_risk_score: number;
    silence_seconds: number;
    channels: NotifyChannel[];
  };
  stats: {
    sent: number;
    failed: number;
    skipped: number;
    last_error?: string | null;
    last_sent_at?: string | null;
  };
  channel_types: Array<{ value: string; label: string }>;
}

/** 报表数据实时从告警、资产、工单与漏洞汇总。 */
export interface SecurityReport {
  period: string;
  period_label: string;
  start: string;
  end: string;
  generated_at: string;
  summary: {
    logs_total: number;
    alerts_total: number;
    alert_events: number;
    closed_alerts: number;
    close_rate: number;
    total_risk: number;
    safety_score: number | null;
  };
  severity: Record<string, number>;
  risk_levels: Record<string, number>;
  status: Record<string, number>;
  top_rules: Array<{ key: string; count: number }>;
  top_hosts: Array<{ key: string; count: number }>;
  top_sources: Array<{ key: string; count: number }>;
  log_sources: Array<{ key: string; count: number }>;
  tickets?: TicketStats;
  vulnerabilities?: VulnStats;
}

