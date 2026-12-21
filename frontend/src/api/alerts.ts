/** 告警 API：查询、详情、状态流转、批量处理、AI 研判、封禁处置，以及告警静默规则。 */
import client from './client';
import { cleanParams } from './helpers';
import type {
  AIAnalysisHistory,
  AIAnalysisResult,
  Alert,
  AlertBanRequest,
  AlertBanResponse,
  AlertFirewallState,
  AlertQuery,
  AlertStatus,
  PageResult,
  SilenceRule,
} from './types';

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

// ---------------------------------------------------------------- AI 研判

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

// ---------------------------------------------------------------- 告警静默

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