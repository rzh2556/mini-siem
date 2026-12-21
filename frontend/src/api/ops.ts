/** 安全运营台账 API：漏洞、合规基线检查、知识库。 */
import client from './client';
import { cleanParams } from './helpers';
import type {
  ComplianceBaseline,
  ComplianceResult,
  ComplianceStats,
  KbArticle,
  Severity,
  Vulnerability,
  VulnStats,
} from './types';

// ---------------------------------------------------------------- 漏洞

/** 漏洞统计。 */
export async function fetchVulnStats(): Promise<VulnStats> {
  const { data } = await client.get<VulnStats>('/vulns/stats');
  return data;
}

/** 分页查询漏洞。 */
export async function fetchVulns(params: {
  page?: number;
  size?: number;
  status?: string;
  severity?: string;
  hostname?: string;
  keyword?: string;
}): Promise<{ total: number; items: Vulnerability[] }> {
  const { data } = await client.get<{ total: number; items: Vulnerability[] }>('/vulns', {
    params: cleanParams(params as Record<string, unknown>),
  });
  return data;
}

/** 新增漏洞。 */
export async function createVuln(payload: {
  title: string;
  hostname?: string;
  cve_id?: string;
  description?: string;
  severity?: Severity;
  cvss?: number;
  solution?: string;
}): Promise<Vulnerability> {
  const { data } = await client.post<Vulnerability>('/vulns', payload);
  return data;
}

/** 更新漏洞状态或处置信息。 */
export async function updateVuln(
  id: string,
  payload: { status?: string; severity?: Severity; solution?: string; hostname?: string },
): Promise<Vulnerability> {
  const { data } = await client.patch<Vulnerability>(`/vulns/${id}`, payload);
  return data;
}

/** 删除漏洞。 */
export async function deleteVuln(id: string): Promise<{ deleted: boolean }> {
  const { data } = await client.delete<{ deleted: boolean }>(`/vulns/${id}`);
  return data;
}

// ---------------------------------------------------------------- 合规

/** 可用的合规基线。 */
export async function fetchComplianceBaselines(): Promise<{ items: ComplianceBaseline[] }> {
  const { data } = await client.get<{ items: ComplianceBaseline[] }>('/compliance/baselines');
  return data;
}

/** 执行基线检查。 */
export async function runComplianceCheck(payload: {
  baseline?: string;
  hours?: number;
}): Promise<{ checked: number; hosts: number; message?: string; results: ComplianceResult[] }> {
  const { data } = await client.post('/compliance/check', payload);
  return data;
}

/** 合规检查结果明细。 */
export async function fetchComplianceResults(
  baseline?: string,
): Promise<{ total: number; items: ComplianceResult[] }> {
  const { data } = await client.get<{ total: number; items: ComplianceResult[] }>(
    '/compliance/results',
    { params: cleanParams({ baseline }) },
  );
  return data;
}

/** 合规统计。 */
export async function fetchComplianceStats(): Promise<ComplianceStats> {
  const { data } = await client.get<ComplianceStats>('/compliance/stats');
  return data;
}

// ---------------------------------------------------------------- 知识库

/** 分页查询知识条目。 */
export async function fetchArticles(params: {
  page?: number;
  size?: number;
  category?: string;
  keyword?: string;
}): Promise<{ total: number; items: KbArticle[]; categories: Record<string, number> }> {
  const { data } = await client.get<{
    total: number;
    items: KbArticle[];
    categories: Record<string, number>;
  }>('/kb', { params: cleanParams(params as Record<string, unknown>) });
  return data;
}

/** 知识条目详情（含完整正文）。 */
export async function fetchArticle(id: string): Promise<KbArticle> {
  const { data } = await client.get<KbArticle>(`/kb/${id}`);
  return data;
}

/** 新增知识条目。 */
export async function createArticle(payload: {
  title: string;
  category?: string;
  tags?: string[];
  content: string;
}): Promise<KbArticle> {
  const { data } = await client.post<KbArticle>('/kb', payload);
  return data;
}

/** 更新知识条目。 */
export async function updateArticle(
  id: string,
  payload: { title: string; category?: string; tags?: string[]; content: string },
): Promise<KbArticle> {
  const { data } = await client.put<KbArticle>(`/kb/${id}`, payload);
  return data;
}

/** 删除知识条目。 */
export async function deleteArticle(id: string): Promise<{ deleted: boolean }> {
  const { data } = await client.delete<{ deleted: boolean }>(`/kb/${id}`);
  return data;
}