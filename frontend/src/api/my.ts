/** 个人设置 API：每账号自己的 AI 配置（用于告警 AI 研判）。 */
import client from './client';
import type {
  AITestResponse,
  FirewallBanRow,
  FirewallBanResponse,
  MyAIConfigResponse,
  MyAIConfigSaveResponse,
} from './types';

/** 用户下拉选项（工单分配人、指派处理人） */
export interface UserOption {
  username: string;
  display_name?: string | null;
  role: string;
  label: string;
}

/** 获取可选用户列表：管理员为全部启用账号，非管理员为与自己负责主机相关的账号 + 自己。 */
export async function fetchUserOptions(): Promise<{ total: number; items: UserOption[] }> {
  const { data } = await client.get<{ total: number; items: UserOption[] }>('/user-options');
  return data;
}

/** 我的主机防火墙状态（按负责主机范围过滤）。 */
export interface MyFirewallStatus {
  config: Record<string, unknown>;
  enabled: boolean;
  dry_run: boolean;
  provider_choices: string[];
  agents: Array<{
    agent_id: string;
    hostname: string;
    version: string;
    firewalls: string[];
    privileged: boolean;
    online: boolean;
    last_seen: string;
    /** 该主机负责人配置的防火墙实现（auto 表示未单独设置，走全局默认） */
    host_provider?: string;
  }>;
  bans: FirewallBanRow[];
  history: FirewallBanRow[];
  commands: Array<{
    id: string;
    hostname: string;
    action: string;
    params: Record<string, unknown>;
    status: string;
    result?: Record<string, unknown> | null;
    issued_at: string;
  }>;
  managed_hosts: string[] | null;
  /** hostname -> 该主机负责人配置的防火墙实现（auto 或具体实现） */
  host_providers?: Record<string, string>;
}

/** 负责人设置自己主机的防火墙实现（auto 或该主机 Agent 上报的可用实现之一）。 */
export async function setMyFirewallProvider(
  hostname: string,
  provider: string,
): Promise<{ message: string; hostname: string; provider: string }> {
  const { data } = await client.put<{ message: string; hostname: string; provider: string }>(
    `/firewall/hosts/${encodeURIComponent(hostname)}/provider`,
    { provider },
  );
  return data;
}

/** 获取我负责主机的防火墙状态与封禁记录。 */
export async function fetchMyFirewall(): Promise<MyFirewallStatus> {
  const { data } = await client.get<MyFirewallStatus>('/firewall/status');
  return data;
}

/** 封禁我负责主机的来源 IP（由该主机 Agent 执行）。 */
export async function myFirewallBan(payload: {
  ip: string;
  hostname: string;
  seconds?: number;
  reason?: string;
}): Promise<FirewallBanResponse> {
  const { data } = await client.post<FirewallBanResponse>('/firewall/bans', payload);
  return data;
}

/** 解封我负责主机的 IP。 */
export async function myFirewallUnban(ip: string, hostname: string): Promise<{ message: string }> {
  const { data } = await client.delete<{ message: string }>(
    `/firewall/bans/${encodeURIComponent(ip)}`,
    { params: { hostname } },
  );
  return data;
}

/** 获取当前账号的个人 AI 配置（密钥为掩码）及是否被授权使用管理员 AI。 */
export async function fetchMyAIConfig(): Promise<MyAIConfigResponse> {
  const { data } = await client.get<MyAIConfigResponse>('/my/ai');
  return data;
}

/** 保存当前账号的个人 AI 配置。 */
export async function saveMyAIConfig(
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
): Promise<MyAIConfigSaveResponse> {
  const { data } = await client.put<MyAIConfigSaveResponse>('/my/ai', payload);
  return data;
}

/** 清空当前账号的个人 AI 配置。 */
export async function resetMyAIConfig(): Promise<MyAIConfigSaveResponse> {
  const { data } = await client.delete<MyAIConfigSaveResponse>('/my/ai');
  return data;
}

/** 测试当前账号的个人 AI 配置连通性。 */
export async function testMyAIConfig(
  payload: Partial<{
    provider: string;
    base_url: string;
    model: string;
    api_key: string;
    timeout_seconds: number;
  }> = {},
): Promise<AITestResponse> {
  const { data } = await client.post<AITestResponse>('/my/ai/test', payload, {
    timeout: 120000,
  });
  return data;
}
