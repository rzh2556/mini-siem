import client from './client';
import { cleanParams } from './helpers';
import type {
  AIConfigResponse,
  AIConfigSaveResponse,
  AITestResponse,
  AdminUserInfo,
  AgentCommandsResponse,
  AgentListResponse,
  AuditListResult,
  EditableSettings,
  FirewallBanRequest,
  FirewallBanResponse,
  FirewallConfig,
  FirewallDetectResponse,
  FirewallResponse,
  GeoConfigResponse,
  GeoConfigSaveResponse,
  GeoConfigUpdate,
  GeoTestRequest,
  GeoTestResponse,
  IngestEncryptionInfo,
  IngestEnvelopeRecord,
  SettingsResponse,
  SettingsSaveResponse,
  SystemInfo,
  UserCreatePayload,
  UserUpdatePayload,
} from './types';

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

export async function regenerateAgentToken(): Promise<{ agent_token: string; message: string }> {
  const { data } = await client.post<{ agent_token: string; message: string }>(
    '/admin/agent-token/regenerate',
  );
  return data;
}

/** 获取加密上报配置与服务端 RSA 公钥。 */
export async function fetchIngestEncryption(): Promise<IngestEncryptionInfo> {
  const { data } = await client.get<IngestEncryptionInfo>('/admin/ingest-encryption');
  return data;
}

/** 开启/关闭强制加密上报（开启后明文 /ingest 与 /ingest/raw 返回 426）。 */
export async function toggleIngestEncryption(
  enabled: boolean,
): Promise<{ message: string; enabled: boolean }> {
  const { data } = await client.put<{ message: string; enabled: boolean }>(
    '/admin/ingest-encryption',
    { enabled },
  );
  return data;
}

/** 重新生成服务端加密密钥对（所有 Agent 需更新公钥）。 */
export async function rotateIngestEncryption(): Promise<IngestEncryptionInfo & { message: string }> {
  const { data } = await client.post<IngestEncryptionInfo & { message: string }>(
    '/admin/ingest-encryption/rotate',
  );
  return data;
}

/** 查询最近加密上报的四份哈希完整性记录与统计。 */
export async function fetchIngestEnvelopes(
  limit = 100,
): Promise<{ total: number; items: IngestEnvelopeRecord[]; stats: IngestEncryptionInfo['stats'] }> {
  const { data } = await client.get<{
    total: number;
    items: IngestEnvelopeRecord[];
    stats: IngestEncryptionInfo['stats'];
  }>('/admin/ingest-encryption/envelopes', { params: { limit } });
  return data;
}

export async function fetchSystemInfo(): Promise<SystemInfo> {
  const { data } = await client.get<SystemInfo>('/admin/system');
  return data;
}

export async function fetchAIConfig(): Promise<AIConfigResponse> {
  const { data } = await client.get<AIConfigResponse>('/admin/ai');
  return data;
}

/** api_key 传空串表示清空，不传表示保持原值。 */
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

/** 可以测试尚未保存的表单值。 */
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

/** 返回封禁策略、各主机的 Agent 能力与封禁记录。 */
export async function fetchFirewall(): Promise<FirewallResponse> {
  const { data } = await client.get<FirewallResponse>('/admin/firewall');
  return data;
}

/** 未传的字段保持不变。 */
export async function saveFirewall(
  payload: Partial<FirewallConfig>,
): Promise<{ message: string; config: FirewallConfig }> {
  const { data } = await client.put<{ message: string; config: FirewallConfig }>(
    '/admin/firewall',
    payload,
  );
  return data;
}

/** 刷新各主机 Agent 上报的防火墙能力。 */
export async function detectFirewall(): Promise<FirewallDetectResponse> {
  const { data } = await client.post<FirewallDetectResponse>('/admin/firewall/detect');
  return data;
}

/** 通过目标主机 Agent 执行封禁。 */
export async function banIp(payload: FirewallBanRequest): Promise<FirewallBanResponse> {
  const { data } = await client.post<FirewallBanResponse>('/admin/firewall/bans', payload);
  return data;
}

/** 通过目标主机 Agent 执行解封；必须指定 hostname。 */
export async function unbanIp(ip: string, hostname: string): Promise<{ message: string }> {
  const { data } = await client.delete<{ message: string }>(
    `/admin/firewall/bans/${encodeURIComponent(ip)}`,
    { params: { hostname } },
  );
  return data;
}

export async function fetchAgents(): Promise<AgentListResponse> {
  const { data } = await client.get<AgentListResponse>('/admin/agents');
  return data;
}

export async function fetchAgentCommands(
  hostname?: string,
  limit = 100,
): Promise<AgentCommandsResponse> {
  const { data } = await client.get<AgentCommandsResponse>('/admin/agents/commands', {
    params: cleanParams({ hostname, limit } as Record<string, unknown>),
  });
  return data;
}

export async function fetchGeoConfig(): Promise<GeoConfigResponse> {
  const { data } = await client.get<GeoConfigResponse>('/admin/geoip');
  return data;
}

/** 未传的字段保持不变。 */
export async function saveGeoConfig(
  payload: GeoConfigUpdate,
): Promise<GeoConfigSaveResponse> {
  const { data } = await client.put<GeoConfigSaveResponse>('/admin/geoip', payload);
  return data;
}

/** 可以传入临时配置；test 接口不会保存或写缓存。 */
export async function testGeoConfig(payload: GeoTestRequest): Promise<GeoTestResponse> {
  const { data } = await client.post<GeoTestResponse>('/admin/geoip/test', payload, {
    timeout: 60000,
  });
  return data;
}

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

export async function fetchUsers(): Promise<{ items: AdminUserInfo[] }> {
  const { data } = await client.get<{ items: AdminUserInfo[] }>('/admin/users');
  return data;
}

export async function createAdminUser(payload: UserCreatePayload): Promise<AdminUserInfo> {
  const { data } = await client.post<AdminUserInfo>('/admin/users', payload);
  return data;
}

export async function updateAdminUser(
  username: string,
  payload: UserUpdatePayload,
): Promise<AdminUserInfo> {
  const { data } = await client.patch<AdminUserInfo>(
    `/admin/users/${encodeURIComponent(username)}`,
    payload,
  );
  return data;
}

export async function deleteAdminUser(username: string): Promise<{ deleted: boolean }> {
  const { data } = await client.delete<{ deleted: boolean }>(
    `/admin/users/${encodeURIComponent(username)}`,
  );
  return data;
}