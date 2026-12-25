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

export async function fetchAlerts(params: AlertQuery): Promise<PageResult<Alert>> {
  const { data } = await client.get<PageResult<Alert>>('/alerts', {
    params: cleanParams(params as Record<string, unknown>),
  });
  return data;
}

export async function fetchAlertDetail(id: string): Promise<Alert> {
  const { data } = await client.get<Alert>(`/alerts/${id}`);
  return data;
}

export async function updateAlert(
  id: string,
  payload: { status?: AlertStatus; comment?: string },
): Promise<Alert> {
  const { data } = await client.patch<Alert>(`/alerts/${id}`, payload);
  return data;
}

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

export async function fetchAlertAnalysis(alertId: string): Promise<AIAnalysisHistory> {
  const { data } = await client.get<AIAnalysisHistory>(`/alerts/${alertId}/analysis`);
  return data;
}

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

export async function unbanAlertSource(alertId: string): Promise<{ message: string }> {
  const { data } = await client.delete<{ message: string }>(`/alerts/${alertId}/ban`);
  return data;
}

export async function fetchSilenceStats(): Promise<{
  total: number;
  active: number;
  expired: number;
  hits: number;
}> {
  const { data } = await client.get('/silence/stats');
  return data;
}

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

/** 解除静默并恢复历史告警。 */
export async function releaseSilenceRule(
  id: string,
): Promise<{ deleted: boolean; restored: number }> {
  const { data } = await client.post<{ deleted: boolean; restored: number }>(
    `/silence/${id}/release`,
  );
  return data;
}