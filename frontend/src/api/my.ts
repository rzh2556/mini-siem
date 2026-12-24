/** 个人设置 API：每账号自己的 AI 配置（用于告警 AI 研判）。 */
import client from './client';
import type {
  AITestResponse,
  MyAIConfigResponse,
  MyAIConfigSaveResponse,
} from './types';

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
