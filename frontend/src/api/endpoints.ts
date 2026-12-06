/** 后端 API 调用封装：按业务域组织，返回强类型结果。 */
import client from './client';
import type {
  AIAnalysisHistory,
  AIAnalysisResult,
  AIConfigResponse,
  AIConfigSaveResponse,
  AITestResponse,
  Alert,
  AlertBanRequest,
  AlertBanResponse,
  AlertFirewallState,
  AlertQuery,
  AlertStatus,
  Asset,
  AssetAlertListResult,
  AssetBulkUpdatePayload,
  AssetCreatePayload,
  AssetListResult,
  AssetQuery,
  AssetStats,
  AssetTrendResponse,
  AssetUpdatePayload,
  AttackChain,
  AuditListResult,
  AnomalyResponse,
  ChainListResult,
  ChangePasswordRequest,
  ForecastResponse,
  Playbook,
  PlaybookRun,
  PlaybookSavePayload,
  ChangePasswordResponse,
  CurrentUser,
  DeleteResult,
  EditableSettings,
  FirewallBanRequest,
  FirewallBanResponse,
  FirewallConfig,
  FirewallDetectResponse,
  FirewallResponse,
  GeoConfigResponse,
  GeoConfigSaveResponse,
  GeoConfigUpdate,
  GeoResponse,
  GeoTestRequest,
  GeoTestResponse,
  HealthResponse,
  IgnoredHost,
  ImpactScope,
  CompromisedAsset,
  ComplianceBaseline,
  ComplianceResult,
  ComplianceStats,
  IntelStats,
  Ioc,
  KbArticle,
  LoginRequest,
  LoginResponse,
  LogEvent,
  LogFilters,
  LogQuery,
  OverviewResponse,
  PageResult,
  NotifyChannel,
  NotifyResponse,
  RiskOverview,
  Rule,
  RulesResponse,
  RuleSavePayload,
  RuleUpdatePayload,
  SecurityReport,
  Severity,
  SilenceRule,
  SigmaImportResponse,
  SettingsResponse,
  SettingsSaveResponse,
  SystemInfo,
  Ticket,
  TicketCreatePayload,
  TicketStats,
  TicketUpdatePayload,
  TimelineResponse,
  UploadBatchList,
  UploadResult,
  Vulnerability,
  VulnStats,
} from './types';

/** 过滤空值参数，避免把空字符串或 undefined 传给后端。 */
function cleanParams(params: Record<string, unknown>): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') {
      result[key] = value;
    }
  });
  return result;
}

/** 健康检查：返回服务与 Elasticsearch 状态。 */
export async function fetchHealth(): Promise<HealthResponse> {
  const { data } = await client.get<HealthResponse>('/health');
  return data;
}

/** 仪表盘总览指标：指标卡与各类 TOP 排行。 */
export async function fetchOverview(hours: number): Promise<OverviewResponse> {
  const { data } = await client.get<OverviewResponse>('/stats/overview', {
    params: { hours },
  });
  return data;
}

/** 日志/告警时间趋势：按指定间隔分桶。 */
export async function fetchTimeline(hours: number, interval: string): Promise<TimelineResponse> {
  const { data } = await client.get<TimelineResponse>('/stats/timeline', {
    params: { hours, interval },
  });
  return data;
}

/** 攻击地图数据：返回带经纬度的攻击源汇总。 */
export async function fetchGeo(hours: number, limit?: number): Promise<GeoResponse> {
  const { data } = await client.get<GeoResponse>('/stats/geo', {
    params: cleanParams({ hours, limit }),
  });
  return data;
}

/** 风险量化统计：安全评分、风险等级分布、风险最高的告警与资产。 */
export async function fetchRiskOverview(hours: number, top = 10): Promise<RiskOverview> {
  const { data } = await client.get<RiskOverview>('/stats/risk', {
    params: { hours, top },
  });
  return data;
}

/** 分页查询告警列表。 */
export async function fetchAlerts(params: AlertQuery): Promise<PageResult<Alert>> {
  const { data } = await client.get<PageResult<Alert>>('/alerts', {
    params: cleanParams(params as Record<string, unknown>),
  });
  return data;
}

/** 查询单条告警详情（含原始日志样本）。 */
export async function fetchAlertDetail(id: string): Promise<Alert> {
  const { data } = await client.get<Alert>(`/alerts/${id}`);
  return data;
}

/** 静默规则统计。 */
export async function fetchSilenceStats(): Promise<{
  total: number;
  active: number;
  expired: number;
  hits: number;
}> {
  const { data } = await client.get('/silence/stats');
  return data;
}

/** 静默规则列表。 */
export async function fetchSilenceRules(
  includeExpired = false,
): Promise<{ total: number; items: SilenceRule[] }> {
  const { data } = await client.get<{ total: number; items: SilenceRule[] }>('/silence', {
    params: { include_expired: includeExpired },
  });
  return data;
}

/** 从某条告警一键生成静默规则（默认锁定「规则 + 来源 IP」）。 */
export async function silenceFromAlert(payload: {
  alert_id: string;
  user?: string;
  reason?: string;
  duration?: string;
}): Promise<SilenceRule> {
  const { data } = await client.post<SilenceRule>('/silence/from-alert', payload);
  return data;
}

/** 手动新增静默规则。 */
export async function createSilenceRule(payload: {
  rule_id: string;
  src_ip?: string;
  host?: string;
  user?: string;
  reason?: string;
  duration?: string;
}): Promise<SilenceRule> {
  const { data } = await client.post<SilenceRule>('/silence', payload);
  return data;
}

/** 解除静默规则（历史告警的静默标记保留）。 */
export async function deleteSilenceRule(id: string): Promise<{ deleted: boolean }> {
  const { data } = await client.delete<{ deleted: boolean }>(`/silence/${id}`);
  return data;
}

/** 解除静默并把此前被静默的历史告警恢复正常。 */
export async function releaseSilenceRule(
  id: string,
): Promise<{ deleted: boolean; restored: number }> {
  const { data } = await client.post<{ deleted: boolean; restored: number }>(
    `/silence/${id}/release`,
  );
  return data;
}

/** 更新单条告警的状态与备注。 */
export async function updateAlert(
  id: string,
  payload: { status?: AlertStatus; comment?: string },
): Promise<Alert> {
  const { data } = await client.patch<Alert>(`/alerts/${id}`, payload);
  return data;
}

/** 批量更新告警状态，返回被更新条数。 */
export async function bulkUpdateAlerts(
  ids: string[],
  status: AlertStatus,
): Promise<{ updated: number }> {
  const { data } = await client.post<{ updated: number }>('/alerts/bulk', { ids, status });
  return data;
}

/** 清空全部告警（含这些告警的 AI 研判结果，不影响日志）。 */
export async function purgeAlerts(): Promise<{ deleted: number; analyses: number }> {
  const { data } = await client.post<{ deleted: number; analyses: number }>('/alerts/purge');
  return data;
}

/** 检索归一化日志，返回服务端分页结果。 */
export async function searchLogs(params: LogQuery): Promise<PageResult<LogEvent>> {
  const { data } = await client.get<PageResult<LogEvent>>('/logs/search', {
    params: cleanParams(params as Record<string, unknown>),
  });
  return data;
}

/** 获取日志检索可用的筛选值（来源类型、主机、等级）。 */
export async function fetchLogFilters(hours = 24): Promise<LogFilters> {
  const { data } = await client.get<LogFilters>('/logs/filters', { params: { hours } });
  return data;
}

/** 分页查询日志文件上传批次列表（用于按批次管理/删除）。 */
export async function listUploadBatches(page = 1, size = 20): Promise<UploadBatchList> {
  const { data } = await client.get<UploadBatchList>('/logs/uploads', { params: { page, size } });
  return data;
}

/** 删除某次上传文件产生的整批日志。 */
export async function deleteUploadBatch(batchId: string): Promise<DeleteResult> {
  const { data } = await client.delete<DeleteResult>(`/logs/uploads/${batchId}`);
  return data;
}

/** 删除单条日志（按日志 ID）。 */
export async function deleteLog(logId: string): Promise<DeleteResult> {
  const { data } = await client.delete<DeleteResult>(`/logs/${logId}`);
  return data;
}

/** 批量删除日志（按日志 ID 列表）。 */
export async function bulkDeleteLogs(ids: string[]): Promise<DeleteResult> {
  const { data } = await client.post<DeleteResult>('/logs/delete', { ids });
  return data;
}

/** 清空全部日志（含上传批次记录，不影响告警）。 */
export async function purgeLogs(): Promise<DeleteResult> {
  const { data } = await client.post<DeleteResult>('/logs/purge');
  return data;
}

/** 获取全部检测规则及启停状态。 */
export async function fetchRules(): Promise<RulesResponse> {
  const { data } = await client.get<RulesResponse>('/rules');
  return data;
}

/** 在线调整规则（启停、等级、阈值）。 */
export async function updateRule(id: string, payload: RuleUpdatePayload): Promise<Rule> {
  const { data } = await client.patch<Rule>(`/rules/${id}`, payload);
  return data;
}

/** 触发后端重新加载规则文件，返回加载条数。 */
export async function reloadRules(): Promise<{ loaded: number }> {
  const { data } = await client.post<{ loaded: number }>('/rules/reload');
  return data;
}

/** 新增一条自定义规则。 */
export async function createRule(payload: RuleSavePayload): Promise<Rule> {
  const { data } = await client.post<Rule>('/rules', payload);
  return data;
}

/** 整体更新一条自定义规则。 */
export async function replaceRule(id: string, payload: RuleSavePayload): Promise<Rule> {
  const { data } = await client.put<Rule>(`/rules/${id}`, payload);
  return data;
}

/** 删除一条自定义规则。 */
export async function removeRule(id: string): Promise<{ deleted: boolean }> {
  const { data } = await client.delete<{ deleted: boolean }>(`/rules/${id}`);
  return data;
}

/**
 * 导入 Sigma 规则 YAML（支持 --- 分隔多条文档）。
 * @param content Sigma YAML 文本
 * @param overwrite 已存在的同 ID 自定义规则是否覆盖更新
 */
export async function importSigmaRules(
  content: string,
  overwrite: boolean,
): Promise<SigmaImportResponse> {
  const { data } = await client.post<SigmaImportResponse>('/rules/import-sigma', {
    content,
    overwrite,
  });
  return data;
}

/** 管理员登录，返回 JWT 与账号信息。 */
export async function login(payload: LoginRequest): Promise<LoginResponse> {
  const { data } = await client.post<LoginResponse>('/auth/login', payload);
  return data;
}

/** 查询当前登录用户，用于校验本地令牌是否仍有效。 */
export async function fetchMe(): Promise<CurrentUser> {
  const { data } = await client.get<CurrentUser>('/auth/me');
  return data;
}

/**
 * 修改当前账号密码。
 * 后端会在改密后作废旧令牌，因此响应里必须带回新 token 供调用方落盘。
 */
export async function changePassword(
  payload: ChangePasswordRequest,
): Promise<ChangePasswordResponse> {
  const { data } = await client.post<ChangePasswordResponse>('/auth/change-password', payload);
  return data;
}

/** 获取系统运行参数。 */
export async function fetchSettings(): Promise<SettingsResponse> {
  const { data } = await client.get<SettingsResponse>('/admin/settings');
  return data;
}

/** 保存系统运行参数（仅提交变化项）。 */
export async function saveSettings(
  payload: Partial<EditableSettings>,
): Promise<SettingsSaveResponse> {
  const { data } = await client.put<SettingsSaveResponse>('/admin/settings', payload);
  return data;
}

/** 重新生成 Agent 采集令牌。 */
export async function regenerateAgentToken(): Promise<{ agent_token: string; message: string }> {
  const { data } = await client.post<{ agent_token: string; message: string }>(
    '/admin/agent-token/regenerate',
  );
  return data;
}

/** 获取系统信息。 */
export async function fetchSystemInfo(): Promise<SystemInfo> {
  const { data } = await client.get<SystemInfo>('/admin/system');
  return data;
}

/**
 * 上传单个日志文件并解析入库。
 * @param file 待上传的日志文件
 * @param host 日志来源主机名，留空由后端使用默认值
 * @param sourceType 日志类型，auto 表示由后端自动识别
 * @param onProgress 可选的上传进度回调，参数为 0-100 的百分比
 */
export async function uploadLogFile(
  file: File,
  host: string,
  sourceType: string,
  onProgress?: (percent: number) => void,
): Promise<UploadResult> {
  const formData = new FormData();
  formData.append('file', file);
  formData.append('host', host);
  formData.append('source_type', sourceType);
  // 不手动设置 Content-Type，交给浏览器自动补全 multipart 的 boundary
  // 大 EVTX 文件解析较慢，单独放宽超时到 10 分钟（全局默认仅 30 秒）
  const { data } = await client.post<UploadResult>('/ingest/upload', formData, {
    timeout: 600000,
    onUploadProgress: (event) => {
      if (!onProgress || !event.total) {
        return;
      }
      onProgress(Math.round((event.loaded / event.total) * 100));
    },
  });
  return data;
}

// ---------------------------------------------------------------- AI 分析

/** 获取 AI 分析配置与可选服务商列表。 */
export async function fetchAIConfig(): Promise<AIConfigResponse> {
  const { data } = await client.get<AIConfigResponse>('/admin/ai');
  return data;
}

/** 保存 AI 分析配置（api_key 传空串表示清空，不传表示保持原值）。 */
export async function saveAIConfig(
  payload: Partial<{
    enabled: boolean;
    provider: string;
    base_url: string;
    model: string;
    api_key: string;
    temperature: number;
    max_tokens: number;
    timeout_seconds: number;
    max_sample_events: number;
    system_prompt: string;
  }>,
): Promise<AIConfigSaveResponse> {
  const { data } = await client.put<AIConfigSaveResponse>('/admin/ai', payload);
  return data;
}

/** 测试 AI 接口连通性（可用尚未保存的表单值）。 */
export async function testAIConfig(
  payload: Partial<{
    provider: string;
    base_url: string;
    model: string;
    api_key: string;
    timeout_seconds: number;
  }> = {},
): Promise<AITestResponse> {
  const { data } = await client.post<AITestResponse>('/admin/ai/test', payload, {
    timeout: 120000,
  });
  return data;
}

/** 清空 AI 配置（含密钥）与历史分析结果。 */
export async function resetAIConfig(): Promise<AIConfigSaveResponse> {
  const { data } = await client.delete<AIConfigSaveResponse>('/admin/ai');
  return data;
}

/** 用 AI 分析指定的「这一条」告警；force=true 时忽略 10 分钟缓存重新分析。 */
export async function analyzeAlert(
  alertId: string,
  force = false,
): Promise<AIAnalysisResult> {
  const { data } = await client.post<AIAnalysisResult>(
    `/alerts/${alertId}/analyze`,
    null,
    { params: { force }, timeout: 180000 },
  );
  return data;
}

/** 查询某条告警的历史 AI 研判（不触发新的模型调用）。 */
export async function fetchAlertAnalysis(alertId: string): Promise<AIAnalysisHistory> {
  const { data } = await client.get<AIAnalysisHistory>(`/alerts/${alertId}/analysis`);
  return data;
}

// ---------------------------------------------------------------- 防火墙封禁

/** 获取防火墙封禁策略、本机探测结果与当前封禁记录。 */
export async function fetchFirewall(): Promise<FirewallResponse> {
  const { data } = await client.get<FirewallResponse>('/admin/firewall');
  return data;
}

/** 增量保存防火墙封禁策略。 */
export async function saveFirewall(
  payload: Partial<FirewallConfig>,
): Promise<{ message: string; config: FirewallConfig }> {
  const { data } = await client.put<{ message: string; config: FirewallConfig }>(
    '/admin/firewall',
    payload,
  );
  return data;
}

/** 强制重新探测本机可用的防火墙实现。 */
export async function detectFirewall(): Promise<FirewallDetectResponse> {
  const { data } = await client.post<FirewallDetectResponse>('/admin/firewall/detect');
  return data;
}

/** 手动封禁一个 IP（不受演练模式限制，立即真实下发）。 */
export async function banIp(payload: FirewallBanRequest): Promise<FirewallBanResponse> {
  const { data } = await client.post<FirewallBanResponse>('/admin/firewall/bans', payload);
  return data;
}

/** 解封一个 IP。 */
export async function unbanIp(ip: string): Promise<{ message: string }> {
  const { data } = await client.delete<{ message: string }>(
    `/admin/firewall/bans/${encodeURIComponent(ip)}`,
  );
  return data;
}

// ---------------------------------------------------------------- 告警处置：封禁源 IP

/** 查看某条告警源 IP 当前的封禁状态。 */
export async function fetchAlertFirewall(alertId: string): Promise<AlertFirewallState> {
  const { data } = await client.get<AlertFirewallState>(`/alerts/${alertId}/firewall`);
  return data;
}

/** 在告警详情页一键封禁源 IP（真实下发，不受演练模式限制）。 */
export async function banAlertSource(
  alertId: string,
  payload: AlertBanRequest = {},
): Promise<AlertBanResponse> {
  const { data } = await client.post<AlertBanResponse>(`/alerts/${alertId}/ban`, payload);
  return data;
}

/** 解封某条告警的源 IP。 */
export async function unbanAlertSource(alertId: string): Promise<{ message: string }> {
  const { data } = await client.delete<{ message: string }>(`/alerts/${alertId}/ban`);
  return data;
}

// ---------------------------------------------------------------- 在线 IP 解析

/** 读取在线 IP 解析配置、预设接口与运行状态。 */
export async function fetchGeoConfig(): Promise<GeoConfigResponse> {
  const { data } = await client.get<GeoConfigResponse>('/admin/geoip');
  return data;
}

/** 增量保存在线 IP 解析配置（未传的字段保持不变）。 */
export async function saveGeoConfig(
  payload: GeoConfigUpdate,
): Promise<GeoConfigSaveResponse> {
  const { data } = await client.put<GeoConfigSaveResponse>('/admin/geoip', payload);
  return data;
}

/** 用当前配置（或临时配置）真实解析一个 IP。 */
export async function testGeoConfig(payload: GeoTestRequest): Promise<GeoTestResponse> {
  const { data } = await client.post<GeoTestResponse>('/admin/geoip/test', payload, {
    timeout: 60000,
  });
  return data;
}

// ---------------------------------------------------------------- 资产

/** 资产统计：总数、来源构成与各维度分布。 */
export async function fetchAssetStats(): Promise<AssetStats> {
  const { data } = await client.get<AssetStats>('/assets/stats');
  return data;
}

/** 分页查询资产列表（支持关键词 / 类型 / 重要性 / 部门 / 状态 / 来源筛选）。 */
export async function fetchAssets(params: AssetQuery): Promise<AssetListResult> {
  const { data } = await client.get<AssetListResult>('/assets', {
    params: cleanParams(params as Record<string, unknown>),
  });
  return data;
}

/** 新建资产。 */
export async function createAsset(payload: AssetCreatePayload): Promise<Asset> {
  const { data } = await client.post<Asset>('/assets', payload);
  return data;
}

/** 更新资产（只提交需要修改的字段）。 */
export async function updateAsset(id: string, payload: AssetUpdatePayload): Promise<Asset> {
  const { data } = await client.put<Asset>(`/assets/${id}`, payload);
  return data;
}

/** 批量标注资产（重要性 / 责任人 / 部门 / 类型 / 状态）。 */
export async function bulkUpdateAssets(
  payload: AssetBulkUpdatePayload,
): Promise<{ updated: number }> {
  const { data } = await client.patch<{ updated: number }>('/assets/bulk', payload);
  return data;
}

/** 删除资产；默认同时加入永久忽略列表，避免下次采集重建。 */
export async function deleteAsset(
  id: string,
  ignore = true,
): Promise<{ deleted: boolean; hostname: string; ignored: boolean }> {
  const { data } = await client.delete<{ deleted: boolean; hostname: string; ignored: boolean }>(
    `/assets/${id}`,
    { params: { ignore } },
  );
  return data;
}

/** 批量删除资产。 */
export async function bulkDeleteAssets(
  ids: string[],
  ignore = true,
): Promise<{ deleted: number }> {
  const { data } = await client.post<{ deleted: number }>('/assets/bulk-delete', ids, {
    params: { ignore },
  });
  return data;
}

/** 该资产的告警列表。 */
export async function fetchAssetAlerts(
  id: string,
  hours = 168,
  page = 1,
  size = 20,
): Promise<AssetAlertListResult> {
  const { data } = await client.get<AssetAlertListResult>(`/assets/${id}/alerts`, {
    params: { hours, page, size },
  });
  return data;
}

/** 该资产的日志量趋势。 */
export async function fetchAssetTrend(id: string, hours = 24): Promise<AssetTrendResponse> {
  const { data } = await client.get<AssetTrendResponse>(`/assets/${id}/trend`, {
    params: { hours },
  });
  return data;
}

/** 永久忽略的主机名列表。 */
export async function fetchIgnoredHosts(): Promise<IgnoredHost[]> {
  const { data } = await client.get<IgnoredHost[]>('/assets/ignored');
  return data;
}

/** 新增永久忽略项（若已有同名资产会一并移除）。 */
export async function addIgnoredHost(payload: {
  hostname: string;
  note?: string;
}): Promise<IgnoredHost[]> {
  const { data } = await client.post<IgnoredHost[]>('/assets/ignored', payload);
  return data;
}

/** 解除忽略，该主机名下次采集会被重新自动发现。 */
export async function removeIgnoredHost(hostname: string): Promise<{ removed: boolean }> {
  const { data } = await client.delete<{ removed: boolean }>(
    `/assets/ignored/${encodeURIComponent(hostname)}`,
  );
  return data;
}

// ---------------------------------------------------------------- 操作审计

/** 分页查询操作审计记录。 */
export async function fetchAuditLogs(params: {
  page?: number;
  size?: number;
  username?: string;
  domain?: string;
  method?: string;
  keyword?: string;
  days?: number;
}): Promise<AuditListResult> {
  const { data } = await client.get<AuditListResult>('/admin/audit', {
    params: cleanParams(params as Record<string, unknown>),
  });
  return data;
}

/** 按保留期清理审计记录（days=0 表示全部清空）。 */
export async function purgeAuditLogs(days = 0): Promise<{ deleted: number }> {
  const { data } = await client.delete<{ deleted: number }>('/admin/audit', { params: { days } });
  return data;
}

// ---------------------------------------------------------------- 工单

/** 工单统计。 */
export async function fetchTicketStats(): Promise<TicketStats> {
  const { data } = await client.get<TicketStats>('/tickets/stats');
  return data;
}

/** 分页查询工单。 */
export async function fetchTickets(params: {
  page?: number;
  size?: number;
  status?: string;
  assignee?: string;
  priority?: string;
  keyword?: string;
  overdue_only?: boolean;
}): Promise<{ total: number; items: Ticket[] }> {
  const { data } = await client.get<{ total: number; items: Ticket[] }>('/tickets', {
    params: cleanParams(params as Record<string, unknown>),
  });
  return data;
}

/** 按告警查未关闭工单（没有则为 null）。 */
export async function fetchTicketByAlert(alertId: string): Promise<{ ticket: Ticket | null }> {
  const { data } = await client.get<{ ticket: Ticket | null }>(`/tickets/by-alert/${alertId}`);
  return data;
}

/** 新建工单（可从告警上下文自动补全）。 */
export async function createTicket(payload: TicketCreatePayload): Promise<Ticket> {
  const { data } = await client.post<Ticket>('/tickets', payload);
  return data;
}

/** 工单详情（含处置记录）。 */
export async function fetchTicket(id: string): Promise<Ticket> {
  const { data } = await client.get<Ticket>(`/tickets/${id}`);
  return data;
}

/** 更新工单：流转状态、指派、调整优先级或填写处置结论。 */
export async function updateTicket(
  id: string,
  payload: TicketUpdatePayload,
): Promise<Ticket> {
  const { data } = await client.patch<Ticket>(`/tickets/${id}`, payload);
  return data;
}

/** 追加处置记录。 */
export async function addTicketComment(id: string, content: string): Promise<Ticket> {
  const { data } = await client.post<Ticket>(`/tickets/${id}/comments`, { content });
  return data;
}

/** 删除工单。 */
export async function deleteTicket(id: string): Promise<{ deleted: boolean }> {
  const { data } = await client.delete<{ deleted: boolean }>(`/tickets/${id}`);
  return data;
}

// ---------------------------------------------------------------- 关联与溯源

/** 攻击链列表。 */
export async function fetchAttackChains(
  hours: number,
  windowMinutes?: number,
): Promise<ChainListResult> {
  const { data } = await client.get<ChainListResult>('/correlation/chains', {
    params: cleanParams({ hours, window_minutes: windowMinutes }),
  });
  return data;
}

/** 单个攻击源的攻击链、路径与失陷判定。 */
export async function fetchChainDetail(
  srcIp: string,
  hours = 72,
): Promise<{
  src_ip: string;
  chain_count: number;
  chains: AttackChain[];
  compromised: CompromisedAsset[];
  impact: ImpactScope | null;
}> {
  const { data } = await client.get(`/correlation/chains/${encodeURIComponent(srcIp)}`, {
    params: { hours },
  });
  return data;
}

/** 影响范围分析。 */
export async function fetchImpact(srcIp: string, hours = 72): Promise<ImpactScope> {
  const { data } = await client.get<ImpactScope>(
    `/trace/impact/${encodeURIComponent(srcIp)}`,
    { params: { hours } },
  );
  return data;
}

/** 疑似失陷资产列表。 */
export async function fetchCompromisedAssets(
  hours = 72,
): Promise<{ total: number; items: CompromisedAsset[]; note: string }> {
  const { data } = await client.get<{ total: number; items: CompromisedAsset[]; note: string }>(
    '/trace/compromised',
    { params: { hours } },
  );
  return data;
}

/** 攻击时间线。 */
export async function fetchAttackTimeline(
  hours = 24,
  limit = 50,
): Promise<{
  items: Array<{
    id: string;
    time: string;
    stage: string;
    stage_label: string;
    rule_name?: string | null;
    severity?: Severity | null;
    risk_score: number;
    host?: string | null;
    src_ip?: string | null;
    count: number;
  }>;
}> {
  const { data } = await client.get('/trace/timeline', { params: { hours, limit } });
  return data;
}

// ---------------------------------------------------------------- 威胁情报

/** IOC 与威胁类型枚举。 */
export async function fetchIntelTypes(): Promise<{ ioc_types: string[]; threat_types: string[] }> {
  const { data } = await client.get('/intel/types');
  return data;
}

/** 情报统计。 */
export async function fetchIntelStats(): Promise<IntelStats> {
  const { data } = await client.get<IntelStats>('/intel/stats');
  return data;
}

/** 分页查询 IOC。 */
export async function fetchIocs(params: {
  page?: number;
  size?: number;
  ioc_type?: string;
  threat?: string;
  keyword?: string;
  active_only?: boolean;
}): Promise<{ total: number; items: Ioc[] }> {
  const { data } = await client.get<{ total: number; items: Ioc[] }>('/intel', {
    params: cleanParams(params as Record<string, unknown>),
  });
  return data;
}

/** 新增 IOC。 */
export async function createIoc(payload: {
  ioc_type: string;
  value: string;
  threat: string;
  severity?: Severity;
  note?: string;
  ttl_days?: number;
}): Promise<Ioc> {
  const { data } = await client.post<Ioc>('/intel', payload);
  return data;
}

/** 批量导入 IOC。 */
export async function bulkImportIocs(payload: {
  items: Array<Record<string, unknown>>;
  source?: string;
}): Promise<{ imported: number; updated: number; skipped: number; total: number }> {
  const { data } = await client.post('/intel/bulk', payload);
  return data;
}

/** 删除 IOC。 */
export async function deleteIoc(id: number): Promise<{ deleted: boolean }> {
  const { data } = await client.delete<{ deleted: boolean }>(`/intel/${id}`);
  return data;
}

// ---------------------------------------------------------------- 漏洞

/** 漏洞统计。 */
export async function fetchVulnStats(): Promise<VulnStats> {
  const { data } = await client.get<VulnStats>('/vulns/stats');
  return data;
}

/** 分页查询漏洞。 */
export async function fetchVulns(params: {
  page?: number;
  size?: number;
  status?: string;
  severity?: string;
  hostname?: string;
  keyword?: string;
}): Promise<{ total: number; items: Vulnerability[] }> {
  const { data } = await client.get<{ total: number; items: Vulnerability[] }>('/vulns', {
    params: cleanParams(params as Record<string, unknown>),
  });
  return data;
}

/** 新增漏洞。 */
export async function createVuln(payload: {
  title: string;
  hostname?: string;
  cve_id?: string;
  description?: string;
  severity?: Severity;
  cvss?: number;
  solution?: string;
}): Promise<Vulnerability> {
  const { data } = await client.post<Vulnerability>('/vulns', payload);
  return data;
}

/** 更新漏洞状态或处置信息。 */
export async function updateVuln(
  id: string,
  payload: { status?: string; severity?: Severity; solution?: string; hostname?: string },
): Promise<Vulnerability> {
  const { data } = await client.patch<Vulnerability>(`/vulns/${id}`, payload);
  return data;
}

/** 删除漏洞。 */
export async function deleteVuln(id: string): Promise<{ deleted: boolean }> {
  const { data } = await client.delete<{ deleted: boolean }>(`/vulns/${id}`);
  return data;
}

// ---------------------------------------------------------------- 合规

/** 可用的合规基线。 */
export async function fetchComplianceBaselines(): Promise<{ items: ComplianceBaseline[] }> {
  const { data } = await client.get<{ items: ComplianceBaseline[] }>('/compliance/baselines');
  return data;
}

/** 执行基线检查。 */
export async function runComplianceCheck(payload: {
  baseline?: string;
  hours?: number;
}): Promise<{ checked: number; hosts: number; message?: string; results: ComplianceResult[] }> {
  const { data } = await client.post('/compliance/check', payload);
  return data;
}

/** 合规检查结果明细。 */
export async function fetchComplianceResults(
  baseline?: string,
): Promise<{ total: number; items: ComplianceResult[] }> {
  const { data } = await client.get<{ total: number; items: ComplianceResult[] }>(
    '/compliance/results',
    { params: cleanParams({ baseline }) },
  );
  return data;
}

/** 合规统计。 */
export async function fetchComplianceStats(): Promise<ComplianceStats> {
  const { data } = await client.get<ComplianceStats>('/compliance/stats');
  return data;
}

// ---------------------------------------------------------------- 知识库

/** 分页查询知识条目。 */
export async function fetchArticles(params: {
  page?: number;
  size?: number;
  category?: string;
  keyword?: string;
}): Promise<{ total: number; items: KbArticle[]; categories: Record<string, number> }> {
  const { data } = await client.get<{ total: number; items: KbArticle[]; categories: Record<string, number> }>(
    '/kb',
    { params: cleanParams(params as Record<string, unknown>) },
  );
  return data;
}

/** 知识条目详情（含完整正文）。 */
export async function fetchArticle(id: string): Promise<KbArticle> {
  const { data } = await client.get<KbArticle>(`/kb/${id}`);
  return data;
}

/** 新增知识条目。 */
export async function createArticle(payload: {
  title: string;
  category?: string;
  tags?: string[];
  content: string;
}): Promise<KbArticle> {
  const { data } = await client.post<KbArticle>('/kb', payload);
  return data;
}

/** 更新知识条目。 */
export async function updateArticle(
  id: string,
  payload: { title: string; category?: string; tags?: string[]; content: string },
): Promise<KbArticle> {
  const { data } = await client.put<KbArticle>(`/kb/${id}`, payload);
  return data;
}

/** 删除知识条目。 */
export async function deleteArticle(id: string): Promise<{ deleted: boolean }> {
  const { data } = await client.delete<{ deleted: boolean }>(`/kb/${id}`);
  return data;
}

// ---------------------------------------------------------------- 预警通知

/** 获取通知配置与运行统计。 */
export async function fetchNotifyConfig(): Promise<NotifyResponse> {
  const { data } = await client.get<NotifyResponse>('/notify');
  return data;
}

/** 保存通知配置。 */
export async function saveNotifyConfig(payload: {
  enabled?: boolean;
  min_risk_level?: Severity;
  min_risk_score?: number;
  silence_seconds?: number;
  channels?: NotifyChannel[];
}): Promise<{ message: string; config: NotifyResponse['config'] }> {
  const { data } = await client.put('/notify', payload);
  return data;
}

/** 测试通知渠道连通性。 */
export async function testNotifyChannel(
  channel: NotifyChannel,
): Promise<{ ok: boolean; message: string }> {
  const { data } = await client.post<{ ok: boolean; message: string }>('/notify/test', channel, {
    timeout: 60000,
  });
  return data;
}

// ---------------------------------------------------------------- 报表

/** 生成安全报表。 */
export async function fetchReport(period: string): Promise<SecurityReport> {
  const { data } = await client.get<SecurityReport>('/reports', { params: { period } });
  return data;
}

/** 报表 CSV 导出地址（带令牌不适合直接下载，改为请求后生成 blob）。 */
export async function exportReport(period: string): Promise<Blob> {
  const { data } = await client.get('/reports/export', {
    params: { period },
    responseType: 'blob',
  });
  return data as Blob;
}

// ---------------------------------------------------------------- 响应编排

/** 可用动作与触发条件枚举。 */
export async function fetchResponseMeta(): Promise<{
  actions: Array<{ value: string; label: string }>;
  triggers: Array<{ value: string; label: string }>;
}> {
  const { data } = await client.get('/response/meta');
  return data;
}

/** 响应编排统计。 */
export async function fetchResponseStats(): Promise<{
  playbooks: number;
  enabled: number;
  runs: number;
  succeeded: number;
  failed: number;
  success_rate: number;
}> {
  const { data } = await client.get('/response/stats');
  return data;
}

/** 剧本列表。 */
export async function fetchPlaybooks(): Promise<{ total: number; items: Playbook[] }> {
  const { data } = await client.get<{ total: number; items: Playbook[] }>('/response/playbooks');
  return data;
}

/** 新建剧本。 */
export async function createPlaybook(payload: PlaybookSavePayload): Promise<Playbook> {
  const { data } = await client.post<Playbook>('/response/playbooks', payload);
  return data;
}

/** 更新剧本。 */
export async function updatePlaybook(
  id: string,
  payload: PlaybookSavePayload,
): Promise<Playbook> {
  const { data } = await client.put<Playbook>(`/response/playbooks/${id}`, payload);
  return data;
}

/** 删除剧本。 */
export async function deletePlaybook(id: string): Promise<{ deleted: boolean }> {
  const { data } = await client.delete<{ deleted: boolean }>(`/response/playbooks/${id}`);
  return data;
}

/** 对指定告警手动执行剧本。 */
export async function runPlaybook(id: string, alertId: string): Promise<PlaybookRun> {
  const { data } = await client.post<PlaybookRun>(`/response/playbooks/${id}/run`, {
    alert_id: alertId,
  });
  return data;
}

/** 剧本执行记录。 */
export async function fetchPlaybookRuns(
  limit = 50,
): Promise<{ total: number; items: PlaybookRun[] }> {
  const { data } = await client.get<{ total: number; items: PlaybookRun[] }>('/response/runs', {
    params: { limit },
  });
  return data;
}

// ---------------------------------------------------------------- 趋势预测与异常检测

/** 态势趋势预测。 */
export async function fetchForecast(
  hours: number,
  interval: string,
  steps = 6,
): Promise<ForecastResponse> {
  const { data } = await client.get<ForecastResponse>('/stats/forecast', {
    params: { hours, interval, steps },
  });
  return data;
}

/** 异常行为基线。 */
export async function fetchAnomalyBaseline(hours = 168): Promise<AnomalyResponse> {
  const { data } = await client.get<AnomalyResponse>('/stats/anomaly', { params: { hours } });
  return data;
}

