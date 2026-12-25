import client from './client';
import type {
  Rule,
  RuleSavePayload,
  RuleUpdatePayload,
  RulesResponse,
  SigmaImportResponse,
} from './types';

export async function fetchRules(): Promise<RulesResponse> {
  const { data } = await client.get<RulesResponse>('/rules');
  return data;
}

export async function updateRule(id: string, payload: RuleUpdatePayload): Promise<Rule> {
  const { data } = await client.patch<Rule>(`/rules/${id}`, payload);
  return data;
}

export async function reloadRules(): Promise<{ loaded: number }> {
  const { data } = await client.post<{ loaded: number }>('/rules/reload');
  return data;
}

export async function createRule(payload: RuleSavePayload): Promise<Rule> {
  const { data } = await client.post<Rule>('/rules', payload);
  return data;
}

/** 整体替换，未传的字段会被清除。 */
export async function replaceRule(id: string, payload: RuleSavePayload): Promise<Rule> {
  const { data } = await client.put<Rule>(`/rules/${id}`, payload);
  return data;
}

export async function removeRule(id: string): Promise<{ deleted: boolean }> {
  const { data } = await client.delete<{ deleted: boolean }>(`/rules/${id}`);
  return data;
}

/** 导入 Sigma YAML，支持 --- 分隔多条；overwrite 控制是否覆盖同 ID 自定义规则。 */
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