/** 全局类型定义：与后端 /api/v1 的响应结构保持一一对应。 */

/** 告警严重等级 */
export type Severity = 'low' | 'medium' | 'high' | 'critical';

/** 告警处理状态 */
export type AlertStatus = 'open' | 'acknowledged' | 'closed';

/** 日志来源类型 */
export type SourceType = 'nginx' | 'apache' | 'ssh' | 'windows' | 'syslog' | 'linux' | 'unknown';

/** 规则类型 */
export type RuleType = 'match' | 'threshold' | 'first_seen';

/** 健康检查响应 */
export interface HealthResponse {
  status: 'ok' | 'degraded';
  version: string;
  /** 语义版本（发版号） */
  base_version?: string;
  /** 当前代码提交短哈希 */
  commit?: string;
  /** 提交日期 YYYY-MM-DD */
  commit_date?: string;
  /** 当前使用的存储后端：sqlite / elasticsearch */
  backend: string;
  /** 存储后端是否可用 */
  storage: boolean;
  rules_loaded: number;
  rules_enabled: number;
}

/** 名称 + 数量 的通用聚合项 */
export interface NameCount {
  name: string;
  count: number;
}

/** 国家 + 数量 的聚合项 */
export interface CountryCount {
  country_code: string;
  count: number;
}

/** TOP 攻击源 IP 聚合项 */
export interface TopSrcIp {
  src_ip: string;
  count: number;
  country_code?: string | null;
  severity?: Severity | null;
}

/** 告警等级分布 */
export interface SeverityDistribution {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

/** 仪表盘总览响应 */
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

/** 时间趋势中的单个数据点 */
export interface TimelinePoint {
  time: string;
  logs: number;
  alerts: number;
}

/** 时间趋势响应 */
export interface TimelineResponse {
  interval: string;
  points: TimelinePoint[];
}

/** IP 地理位置信息 */
export interface GeoInfo {
  country?: string | null;
  country_code?: string | null;
  city?: string | null;
  lat?: number | null;
  lon?: number | null;
}

/** 攻击地图上的一个攻击源 */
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

/** 攻击地图响应 */
export interface GeoResponse {
  total: number;
  attackers: GeoAttacker[];
  updated_at: string;
}

/** 攻击源排行榜条目 */
export interface AttackerItem {
  src_ip: string;
  count: number;
  hosts: string[];
  rules: string[];
  country_code?: string | null;
  severity?: Severity | null;
  last_seen?: string | null;
}

/** 攻击源排行榜响应 */
export interface AttackersResponse {
  hours: number;
  items: AttackerItem[];
}

/** 告警关联的原始日志样本 */
export interface AlertSample {
  timestamp: string;
  host?: string | null;
  src_ip?: string | null;
  raw: string;
}

/** 告警实体 */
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
  created_at?: string | null;
  updated_at?: string | null;
}

/** 归一化日志事件 */
export interface LogEvent {
  id?: string | null;
  /** 所属上传批次号（文件上传时写入，Agent 直报为空） */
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

/** 通用分页响应 */
export interface PageResult<T> {
  total: number;
  items: T[];
}

/** 日志检索筛选项 */
export interface LogFilters {
  source_types: string[];
  hosts: string[];
  levels: string[];
}

/** 规则匹配条件 */
export interface RuleCondition {
  field: string;
  regex?: string | null;
  equals?: unknown;
  contains?: string | null;
  /** 不包含子串（大小写不敏感） */
  not_contains?: string | null;
  in?: unknown[] | null;
  not_in?: unknown[] | null;
  gt?: number | null;
  lt?: number | null;
}

/** 阈值规则配置 */
export interface ThresholdConfig {
  count: number;
  window: number;
  group_by: string[];
}

/** 时间窗条件配置 */
export interface TimeWindowConfig {
  start: string;
  end: string;
  mode: 'inside' | 'outside';
}

/** 降噪配置 */
export interface SuppressionConfig {
  cooldown?: number | null;
  ignore_ips?: string[];
  ignore_internal?: boolean;
}

/** 检测规则 */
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
  /** 是否为后台新增的自定义规则（内置规则不可删除/整体修改） */
  managed?: boolean;
}

/** 规则列表响应 */
export interface RulesResponse {
  total: number;
  enabled: number;
  items: Rule[];
}

/** 规则在线调整入参 */
export interface RuleUpdatePayload {
  enabled?: boolean;
  severity?: Severity;
  threshold?: ThresholdConfig;
}

/** 规则创建/整体更新入参与规则实体一致（managed 等运行期字段由后端忽略） */
export type RuleSavePayload = Rule;

/** 单条 Sigma 文档的导入结果 */
export interface SigmaImportItem {
  title: string;
  sigma_id?: string | null;
  rule_ids?: string[] | null;
  severity?: string | null;
  /** imported 已导入 / skipped 跳过（重复或内置冲突）/ error 转换失败 */
  status: 'imported' | 'skipped' | 'error';
  warnings?: string[] | null;
  error?: string | null;
}

/** Sigma 规则导入汇总结果 */
export interface SigmaImportResponse {
  imported: number;
  skipped: number;
  failed: number;
  items: SigmaImportItem[];
}

/** 管理员登录入参 */
export interface LoginRequest {
  username: string;
  password: string;
}

/** 登录成功响应 */
export interface LoginResponse {
  access_token: string;
  token_type: string;
  expires_at: string;
  username: string;
  /** 是否必须先修改默认密码 */
  must_change_password: boolean;
}

/** 当前登录用户 */
export interface CurrentUser {
  username: string;
  /** 是否仍在使用初始密码（为 true 时后端除改密外的接口一律 403） */
  must_change_password: boolean;
}

/** 修改密码入参 */
export interface ChangePasswordRequest {
  old_password: string;
  new_password: string;
}

/**
 * 修改密码响应。
 * 改密会递增后端的 token_version，旧 JWT 立即失效，所以响应里带回了新令牌，
 * 前端必须落盘，否则下一次请求就会 401。
 */
export interface ChangePasswordResponse {
  message: string;
  access_token: string;
  expires_at: string;
  username: string;
  must_change_password: boolean;
}

/** 后台可编辑的运行参数 */
export interface EditableSettings {
  es_retention_days: number;
  alert_cooldown: number;
  min_alert_severity: Severity;
  ip_whitelist: string;
  ignore_internal_src: boolean;
  geoip_online_fallback: boolean;
  /** 离线库可用时是否跳过在线解析 */
  geoip_offline_only: boolean;
  /** 解析优先级：true=先请求在线接口，false=先查本地离线库 */
  geoip_prefer_online: boolean;
  geoip_db_path: string;
  log_level: string;
  cors_origins: string;
  api_token: string;
  agent_token: string;
  /** 是否允许 Agent 自动采集上报（关闭后采集接口一律拒绝） */
  agent_ingest_enabled: boolean;
  rules_reload_interval: number;
  /** 单文件上传大小上限（MB） */
  max_upload_mb: number;
  /** 单文件最多解析的日志条数 */
  max_upload_lines: number;
}

/** 只读部署参数 */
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

/** 系统设置查询响应 */
export interface SettingsResponse {
  editable: EditableSettings;
  read_only: ReadOnlySettings;
  restart_required_keys: string[];
}

/** 系统设置保存响应 */
export interface SettingsSaveResponse {
  message: string;
  restart_required: boolean;
  editable: EditableSettings;
}

/** 系统信息 */
export interface SystemInfo {
  version: string;
  /** 语义版本（发版号），完整 version 形如 1.1.0+a1b2c3d */
  base_version?: string;
  /** 当前代码提交短哈希（无 git 环境时为空） */
  commit?: string;
  /** 提交日期 YYYY-MM-DD */
  commit_date?: string;
  /** 工作区存在未提交改动时为 true */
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

/** 告警列表可排序字段 */
export type AlertSortField = 'last_seen' | 'first_seen' | 'count';

/** 告警列表查询参数 */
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
  /** 排序字段，默认按最近发生时间 */
  sort?: AlertSortField;
  /** 排序方向 */
  order?: 'asc' | 'desc';
}

/** 日志文件上传后的解析结果预览条目 */
export interface UploadPreviewItem {
  /** 事件时间（ISO 字符串） */
  timestamp?: string;
  /** 源 IP */
  src_ip?: string | null;
  /** 关联用户 */
  user?: string | null;
  /** 日志等级 */
  level?: string;
  /** 日志摘要 */
  message?: string;
  /** 命中的规则 ID 列表 */
  matched?: string[];
}

/** 日志文件上传解析结果 */
export interface UploadResult {
  /** 本次上传的批次号，可用于按批次删除该批日志 */
  batch_id: string;
  /** 上传的文件名 */
  filename: string;
  /** 后端解析出的日志类型 */
  source_type: string;
  /** 是否由后端自动识别日志类型 */
  auto_detected: boolean;
  /** 文件总行数 */
  total_lines: number;
  /** 成功解析入库的条数 */
  accepted: number;
  /** 跳过的条数（空行、解析失败） */
  skipped: number;
  /** 是否因超出 MAX_UPLOAD_LINES 而丢弃了文件尾部的行 */
  truncated: boolean;
  /** 因超出行数上限被丢弃的行数 */
  dropped_lines: number;
  /** 本次新产生的告警数 */
  alerts: number;
  /** 前若干条解析结果预览 */
  preview: UploadPreviewItem[];
}

/** 上传批次条目（按文件批次管理，用于展示与删除本批日志） */export interface UploadBatchItem {
  batch_id: string;
  filename?: string | null;
  host?: string | null;
  source_type?: string | null;
  /** 上传时解析出的总行数 */
  total: number;
  /** 上传时成功入库条数 */
  accepted: number;
  /** 上传时产生的告警数 */
  alerts: number;
  /** 文件字节大小 */
  size_bytes: number;
  note?: string | null;
  created_at?: string | null;
  /** 当前库中仍存在的该批次日志条数（可能因单条删除而减少） */
  current: number;
}

/** 上传批次分页响应 */
export interface UploadBatchList {
  total: number;
  items: UploadBatchItem[];
}

/** 删除操作结果 */
export interface DeleteResult {
  deleted: number;
  message?: string;
}

/** 日志检索参数 */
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

// ---------------------------------------------------------------- AI 分析

/** 大模型服务商预设 */
export interface AIProvider {
  key: string;
  label: string;
  base_url: string;
  model: string;
  protocol: string;
}

/** AI 分析配置（api_key 为掩码值，绝不回明文） */
export interface AIConfig {
  enabled: boolean;
  provider: string;
  provider_label: string;
  base_url: string;
  model: string;
  /** 掩码后的密钥，例如 sk-****abcd；未配置时为空串 */
  api_key: string;
  /** 是否已配置密钥（用于判断能否直接使用以及是否要重新填写） */
  api_key_set: boolean;
  temperature: number;
  max_tokens: number;
  timeout_seconds: number;
  max_sample_events: number;
  system_prompt: string;
  effective_base_url: string;
  effective_model: string;
  protocol: string;
  /** 配置是否完整且已启用，可直接分析 */
  ready: boolean;
}

/** AI 配置读取响应 */
export interface AIConfigResponse {
  config: AIConfig;
  providers: AIProvider[];
}

/** AI 配置保存响应 */
export interface AIConfigSaveResponse {
  message: string;
  config: AIConfig;
}

/** 连通性测试结果 */
export interface AITestResponse {
  ok: boolean;
  elapsed_seconds: number;
  model: string;
  reply: string;
  message: string;
}

/** 一次告警的 AI 研判结果 */
export interface AIAnalysisResult {
  alert_id: string;
  model: string;
  content: string;
  created_at: string;
  operator: string;
  /** true 表示复用了 10 分钟内的历史结果而未重新调用模型 */
  cached: boolean;
}

/** 某条告警的研判历史 */
export interface AIAnalysisHistory {
  alert_id: string;
  latest: Omit<AIAnalysisResult, 'alert_id' | 'cached'> | null;
  history: Omit<AIAnalysisResult, 'alert_id' | 'cached'>[];
}

/** 防火墙联动策略（仅对实时采集产生的新告警生效） */
export interface FirewallConfig {
  enabled: boolean;
  /** auto 表示自动选择本机可用防火墙，也可写死 firewalld/ufw/nft/iptables/windows */
  provider: string;
  /** 演练模式：只记录不真正下发封禁命令 */
  dry_run: boolean;
  /** 达到该等级的告警才触发封禁 */
  min_severity: Severity;
  /** 封禁时长（秒），到期自动解封 */
  ban_seconds: number;
  /** 只对这些规则 ID 生效，空表示全部规则 */
  trigger_rules: string[];
  /** 不封禁的 IP，逗号分隔 */
  ignore_ips: string;
  /** 同时生效的封禁条数上限 */
  max_active_bans: number;
  /** 每小时最多封禁次数 */
  max_bans_per_hour: number;
}

/** 本机检测到的防火墙实现 */
export interface FirewallProviderInfo {
  name: string;
  label: string;
  available: boolean;
  /** 对应命令是否安装在系统上（装了但没权限时 available=false、installed=true） */
  installed: boolean;
  /** 探测时实际执行的只读命令，便于用户手动复现 */
  probe: string;
  note: string;
}

/** 一条封禁记录 */
export interface FirewallBanRow {
  id: number;
  ip: string;
  rule_id: string | null;
  alert_id: string | null;
  reason: string;
  provider: string;
  /** auto = 告警自动封禁，manual = 手动封禁 */
  operator: string;
  dry_run: boolean;
  created_at: string;
  expires_at: string | null;
  removed_at: string | null;
  remove_reason: string | null;
  /** 人类可读的到期时间（永久 / YYYY-MM-DD HH:MM:SS） */
  expires_at_text: string;
  created_at_text: string;
}

/** 防火墙状态 */
export interface FirewallStatus {
  config: FirewallConfig;
  providers: FirewallProviderInfo[];
  /** 可用的防火墙实现名称列表 */
  available: string[];
  provider: string;
  provider_label: string;
  active_count: number;
  auto_bans_total: number;
  last_error: string;
  last_action_at: string | null;
  /** 后端进程的运行身份，用于判断是否有权限操作防火墙 */
  process_user: string;
  /** 后端进程是否以 root / 管理员身份运行 */
  is_root: boolean;
  platform: string;
  /** 封禁规则累计丢弃的数据包数（仅 nftables 支持计数） */
  blocked_packets: number;
  /** 封禁规则累计丢弃的字节数 */
  blocked_bytes: number;
  /** 当前实现是否支持计数 */
  blocked_supported: boolean;
}

/** 防火墙总览响应（状态 + 生效中的封禁 + 历史） */
export interface FirewallResponse extends FirewallStatus {
  bans: FirewallBanRow[];
  history: FirewallBanRow[];
}

/** 本机防火墙探测响应 */
export interface FirewallDetectResponse {
  providers: FirewallProviderInfo[];
  /** 可用的防火墙实现名称列表 */
  available: string[];
  message: string;
}

/** 手动封禁请求 */
export interface FirewallBanRequest {
  ip: string;
  seconds?: number;
  reason?: string;
}

/** 封禁结果 */
export interface FirewallBanResponse {
  message: string;
  ban: FirewallBanRow;
}

/** 封禁记录列表响应 */
export interface FirewallBansResponse {
  active: FirewallBanRow[];
  history: FirewallBanRow[];
  provider: string;
}

/** 某条告警源 IP 的封禁状态 */
export interface AlertFirewallState {
  src_ip: string;
  banned: boolean;
  ban: FirewallBanRow | null;
  /** 自动封禁总开关是否打开 */
  enabled: boolean;
  /** 当前是否为演练模式（手动封禁不受影响） */
  dry_run: boolean;
  provider_label: string;
  /** 是否探测到可用防火墙 */
  available: boolean;
}

/** 在告警详情页封禁源 IP 的入参 */
export interface AlertBanRequest {
  seconds?: number;
  reason?: string;
}

/** 告警封禁结果 */
export interface AlertBanResponse {
  message: string;
  ban: FirewallBanRow;
}

/** 在线 IP 解析接口预设 */
export interface GeoProvider {
  name: string;
  label: string;
  url_template: string;
  need_key: boolean;
  note: string;
  /** 默认字段映射，切换服务商时用于自动回填 */
  fields: Record<string, string>;
  coord_order: 'latlon' | 'lonlat';
  key_param: string;
  success_path: string;
  success_value: string;
}

/** 在线 IP 解析配置（密钥只回掩码） */
export interface GeoConfig {
  enabled: boolean;
  provider: string;
  provider_label: string;
  url_template: string;
  /** 掩码形式，如 ama****7890 */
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

/** 在线 IP 解析配置响应 */
export interface GeoConfigResponse {
  config: GeoConfig;
  providers: GeoProvider[];
  /** 离线 mmdb 是否加载成功 */
  offline_loaded: boolean;
  offline_db: string;
  online_fallback: boolean;
  cache_size: number;
  last_error: string;
}

/** 在线 IP 解析配置保存结果 */
export interface GeoConfigSaveResponse {
  message: string;
  config: GeoConfig;
}

/** 在线 IP 解析配置更新入参 */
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

/** 测试解析入参 */
export interface GeoTestRequest {
  ip: string;
  config?: GeoConfigUpdate;
  /** 跳过本地离线库，直接请求在线接口（配置页默认开启） */
  force_online?: boolean;
}

/** 测试解析结果 */
export interface GeoTestResponse {
  ok: boolean;
  message: string;
  geo: GeoInfo | null;
  raw: Record<string, unknown> | null;
  url: string;
  /** online / offline，空串表示未解析成功 */
  source: string;
}


