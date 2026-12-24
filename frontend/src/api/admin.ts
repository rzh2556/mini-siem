/** 系统管理 API：运行参数、Agent 令牌、系统信息、AI 配置、防火墙、IP 解析、操作审计。 */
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
  SettingsResponse,
  SettingsSaveResponse,
  SystemInfo,
  UserCreatePayload,
  UserUpdatePayload,
} from './types';

// ---------------------------------------------------------------- 运行参数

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

/** 刷新各主机的 Agent 防火墙能力（服务端不再探测本机）。 */
export async function detectFirewall(): Promise<FirewallDetectResponse> {
  const { data } = await client.post<FirewallDetectResponse>('/admin/firewall/detect');
  return data;
}

/** 向目标主机的 Agent 下发封禁指令。 */
export async function banIp(payload: FirewallBanRequest): Promise<FirewallBanResponse> {
  const { data } = await client.post<FirewallBanResponse>('/admin/firewall/bans', payload);
  return data;
}

/** 向目标主机的 Agent 下发解封指令。 */
export async function unbanIp(ip: string, hostname: string): Promise<{ message: string }> {
  const { data } = await client.delete<{ message: string }>(
    `/admin/firewall/bans/${encodeURIComponent(ip)}`,
    { params: { hostname } },
  );
  return data;
}

/** 查询已注册的 Agent（含在线状态与可用防火墙）。 */
export async function fetchAgents(): Promise<AgentListResponse> {
  const { data } = await client.get<AgentListResponse>('/admin/agents');
  return data;
}

/** 查询下发给 Agent 的最近指令记录。 */
export async function fetchAgentCommands(
  hostname?: string,
  limit = 100,
): Promise<AgentCommandsResponse> {
  const { data } = await client.get<AgentCommandsResponse>('/admin/agents/commands', {
    params: cleanParams({ hostname, limit } as Record<string, unknown>),
  });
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

// ---------------------------------------------------------------- 账号管理

/** 列出全部账号及负责主机。 */
export async function fetchUsers(): Promise<{ items: AdminUserInfo[] }> {
  const { data } = await client.get<{ items: AdminUserInfo[] }>('/admin/users');
  return data;
}

/** 创建账号并分配负责主机。 */
export async function createAdminUser(payload: UserCreatePayload): Promise<AdminUserInfo> {
  const { data } = await client.post<AdminUserInfo>('/admin/users', payload);
  return data;
}

/** 修改账号（角色 / 显示名 / 启停 / 重置密码 / 主机范围）。 */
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

/** 删除账号。 */
export async function deleteAdminUser(username: string): Promise<{ deleted: boolean }> {
  const { data } = await client.delete<{ deleted: boolean }>(
    `/admin/users/${encodeURIComponent(username)}`,
  );
  return data;
}