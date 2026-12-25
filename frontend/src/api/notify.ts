import client from './client';
import type {
  NotifyChannel,
  NotifyResponse,
  Playbook,
  PlaybookRun,
  PlaybookSavePayload,
  SecurityReport,
  Severity,
} from './types';

export async function fetchNotifyConfig(): Promise<NotifyResponse> {
  const { data } = await client.get<NotifyResponse>('/notify');
  return data;
}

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

export async function testNotifyChannel(
  channel: NotifyChannel,
): Promise<{ ok: boolean; message: string }> {
  const { data } = await client.post<{ ok: boolean; message: string }>('/notify/test', channel, {
    timeout: 60000,
  });
  return data;
}

export async function fetchReport(period: string): Promise<SecurityReport> {
  const { data } = await client.get<SecurityReport>('/reports', { params: { period } });
  return data;
}

/** 带令牌不适合直接下载，改为经 axios 请求取得 blob。 */
export async function exportReport(period: string): Promise<Blob> {
  const { data } = await client.get('/reports/export', {
    params: { period },
    responseType: 'blob',
  });
  return data as Blob;
}

export async function fetchResponseMeta(): Promise<{
  actions: Array<{ value: string; label: string }>;
  triggers: Array<{ value: string; label: string }>;
}> {
  const { data } = await client.get('/response/meta');
  return data;
}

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

export async function fetchPlaybooks(): Promise<{ total: number; items: Playbook[] }> {
  const { data } = await client.get<{ total: number; items: Playbook[] }>('/response/playbooks');
  return data;
}

export async function createPlaybook(payload: PlaybookSavePayload): Promise<Playbook> {
  const { data } = await client.post<Playbook>('/response/playbooks', payload);
  return data;
}

export async function updatePlaybook(
  id: string,
  payload: PlaybookSavePayload,
): Promise<Playbook> {
  const { data } = await client.put<Playbook>(`/response/playbooks/${id}`, payload);
  return data;
}

export async function deletePlaybook(id: string): Promise<{ deleted: boolean }> {
  const { data } = await client.delete<{ deleted: boolean }>(`/response/playbooks/${id}`);
  return data;
}

export async function runPlaybook(id: string, alertId: string): Promise<PlaybookRun> {
  const { data } = await client.post<PlaybookRun>(`/response/playbooks/${id}/run`, {
    alert_id: alertId,
  });
  return data;
}

export async function fetchPlaybookRuns(
  limit = 50,
): Promise<{ total: number; items: PlaybookRun[] }> {
  const { data } = await client.get<{ total: number; items: PlaybookRun[] }>('/response/runs', {
    params: { limit },
  });
  return data;
}