import client from './client';
import { cleanParams } from './helpers';
import type {
  Asset,
  AssetAlertListResult,
  AssetBulkUpdatePayload,
  AssetCreatePayload,
  AssetListResult,
  AssetQuery,
  AssetStats,
  AssetTrendResponse,
  AssetUpdatePayload,
  IgnoredHost,
} from './types';

export async function fetchAssetStats(): Promise<AssetStats> {
  const { data } = await client.get<AssetStats>('/assets/stats');
  return data;
}

export async function fetchAssets(params: AssetQuery): Promise<AssetListResult> {
  const { data } = await client.get<AssetListResult>('/assets', {
    params: cleanParams(params as Record<string, unknown>),
  });
  return data;
}

export async function createAsset(payload: AssetCreatePayload): Promise<Asset> {
  const { data } = await client.post<Asset>('/assets', payload);
  return data;
}

export async function updateAsset(id: string, payload: AssetUpdatePayload): Promise<Asset> {
  const { data } = await client.put<Asset>(`/assets/${id}`, payload);
  return data;
}

export async function bulkUpdateAssets(
  payload: AssetBulkUpdatePayload,
): Promise<{ updated: number }> {
  const { data } = await client.patch<{ updated: number }>('/assets/bulk', payload);
  return data;
}

/** 删除资产；默认同时加入永久忽略列表，避免下次采集重建。 */
export async function deleteAsset(
  id: string,
  ignore = true,
): Promise<{ deleted: boolean; hostname: string; ignored: boolean }> {
  const { data } = await client.delete<{ deleted: boolean; hostname: string; ignored: boolean }>(
    `/assets/${id}`,
    { params: { ignore } },
  );
  return data;
}

export async function bulkDeleteAssets(
  ids: string[],
  ignore = true,
): Promise<{ deleted: number }> {
  const { data } = await client.post<{ deleted: number }>('/assets/bulk-delete', ids, {
    params: { ignore },
  });
  return data;
}

export async function fetchAssetAlerts(
  id: string,
  hours = 168,
  page = 1,
  size = 20,
): Promise<AssetAlertListResult> {
  const { data } = await client.get<AssetAlertListResult>(`/assets/${id}/alerts`, {
    params: { hours, page, size },
  });
  return data;
}

export async function fetchAssetTrend(id: string, hours = 24): Promise<AssetTrendResponse> {
  const { data } = await client.get<AssetTrendResponse>(`/assets/${id}/trend`, {
    params: { hours },
  });
  return data;
}

export async function fetchIgnoredHosts(): Promise<IgnoredHost[]> {
  const { data } = await client.get<IgnoredHost[]>('/assets/ignored');
  return data;
}

/** 已有同名资产会一并移除。 */
export async function addIgnoredHost(payload: {
  hostname: string;
  note?: string;
}): Promise<IgnoredHost[]> {
  const { data } = await client.post<IgnoredHost[]>('/assets/ignored', payload);
  return data;
}

/** 解除忽略，该主机名下次采集会被重新自动发现。 */
export async function removeIgnoredHost(hostname: string): Promise<{ removed: boolean }> {
  const { data } = await client.delete<{ removed: boolean }>(
    `/assets/ignored/${encodeURIComponent(hostname)}`,
  );
  return data;
}