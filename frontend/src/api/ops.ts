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

export async function fetchVulnStats(): Promise<VulnStats> {
  const { data } = await client.get<VulnStats>('/vulns/stats');
  return data;
}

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

export async function updateVuln(
  id: string,
  payload: { status?: string; severity?: Severity; solution?: string; hostname?: string },
): Promise<Vulnerability> {
  const { data } = await client.patch<Vulnerability>(`/vulns/${id}`, payload);
  return data;
}

export async function deleteVuln(id: string): Promise<{ deleted: boolean }> {
  const { data } = await client.delete<{ deleted: boolean }>(`/vulns/${id}`);
  return data;
}

export async function fetchComplianceBaselines(): Promise<{ items: ComplianceBaseline[] }> {
  const { data } = await client.get<{ items: ComplianceBaseline[] }>('/compliance/baselines');
  return data;
}

export async function runComplianceCheck(payload: {
  baseline?: string;
  hours?: number;
}): Promise<{ checked: number; hosts: number; message?: string; results: ComplianceResult[] }> {
  const { data } = await client.post('/compliance/check', payload);
  return data;
}

export async function fetchComplianceResults(
  baseline?: string,
): Promise<{ total: number; items: ComplianceResult[] }> {
  const { data } = await client.get<{ total: number; items: ComplianceResult[] }>(
    '/compliance/results',
    { params: cleanParams({ baseline }) },
  );
  return data;
}

export async function fetchComplianceStats(): Promise<ComplianceStats> {
  const { data } = await client.get<ComplianceStats>('/compliance/stats');
  return data;
}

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

export async function createArticle(payload: {
  title: string;
  category?: string;
  tags?: string[];
  content: string;
}): Promise<KbArticle> {
  const { data } = await client.post<KbArticle>('/kb', payload);
  return data;
}

export async function updateArticle(
  id: string,
  payload: { title: string; category?: string; tags?: string[]; content: string },
): Promise<KbArticle> {
  const { data } = await client.put<KbArticle>(`/kb/${id}`, payload);
  return data;
}

export async function deleteArticle(id: string): Promise<{ deleted: boolean }> {
  const { data } = await client.delete<{ deleted: boolean }>(`/kb/${id}`);
  return data;
}