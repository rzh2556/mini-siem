/** 检测规则 API：列表、在线调整、热加载、自定义规则 CRUD、Sigma 导入。 */
import client from './client';
import type {
  Rule,
  RuleSavePayload,
  RuleUpdatePayload,
  RulesResponse,
  SigmaImportResponse,
} from './types';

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