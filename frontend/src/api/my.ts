import client from './client';
import type {
  AITestResponse,
  FirewallBanRow,
  FirewallBanResponse,
  MyAIConfigResponse,
  MyAIConfigSaveResponse,
} from './types';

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

/** 仅包含当前账号负责主机的数据。 */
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
    /** auto 表示未单独设置，回退到全局默认。 */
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

export async function fetchMyFirewall(): Promise<MyFirewallStatus> {
  const { data } = await client.get<MyFirewallStatus>('/firewall/status');
  return data;
}

/** 由该主机 Agent 执行封禁。 */
export async function myFirewallBan(payload: {
  ip: string;
  hostname: string;
  seconds?: number;
  reason?: string;
}): Promise<FirewallBanResponse> {
  const { data } = await client.post<FirewallBanResponse>('/firewall/bans', payload);
  return data;
}

export async function myFirewallUnban(ip: string, hostname: string): Promise<{ message: string }> {
  const { data } = await client.delete<{ message: string }>(
    `/firewall/bans/${encodeURIComponent(ip)}`,
    { params: { hostname } },
  );
  return data;
}

/** 密钥只返回掩码。 */
export async function fetchMyAIConfig(): Promise<MyAIConfigResponse> {
  const { data } = await client.get<MyAIConfigResponse>('/my/ai');
  return data;
}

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

export async function resetMyAIConfig(): Promise<MyAIConfigSaveResponse> {
  const { data } = await client.delete<MyAIConfigSaveResponse>('/my/ai');
  return data;
}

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
