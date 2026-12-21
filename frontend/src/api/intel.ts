/** 威胁情报 API：类型枚举、统计、IOC 列表与增删、批量导入。 */
import client from './client';
import { cleanParams } from './helpers';
import type { IntelStats, Ioc, Severity } from './types';

/** IOC 与威胁类型枚举。 */
export async function fetchIntelTypes(): Promise<{ ioc_types: string[]; threat_types: string[] }> {
  const { data } = await client.get('/intel/types');
  return data;
}

/** 情报统计。 */
export async function fetchIntelStats(): Promise<IntelStats> {
  const { data } = await client.get<IntelStats>('/intel/stats');
  return data;
}

/** 分页查询 IOC。 */
export async function fetchIocs(params: {
  page?: number;
  size?: number;
  ioc_type?: string;
  threat?: string;
  keyword?: string;
  active_only?: boolean;
}): Promise<{ total: number; items: Ioc[] }> {
  const { data } = await client.get<{ total: number; items: Ioc[] }>('/intel', {
    params: cleanParams(params as Record<string, unknown>),
  });
  return data;
}

/** 新增 IOC。 */
export async function createIoc(payload: {
  ioc_type: string;
  value: string;
  threat: string;
  severity?: Severity;
  note?: string;
  ttl_days?: number;
}): Promise<Ioc> {
  const { data } = await client.post<Ioc>('/intel', payload);
  return data;
}

/** 批量导入 IOC。 */
export async function bulkImportIocs(payload: {
  items: Array<Record<string, unknown>>;
  source?: string;
}): Promise<{ imported: number; updated: number; skipped: number; total: number }> {
  const { data } = await client.post('/intel/bulk', payload);
  return data;
}

/** 删除 IOC。 */
export async function deleteIoc(id: number): Promise<{ deleted: boolean }> {
  const { data } = await client.delete<{ deleted: boolean }>(`/intel/${id}`);
  return data;
}