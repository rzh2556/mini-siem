import client from './client';
import { cleanParams } from './helpers';
import type {
  AttackChain,
  ChainListResult,
  CompromisedAsset,
  ImpactScope,
  Severity,
} from './types';

export async function fetchAttackChains(
  hours: number,
  windowMinutes?: number,
): Promise<ChainListResult> {
  const { data } = await client.get<ChainListResult>('/correlation/chains', {
    params: cleanParams({ hours, window_minutes: windowMinutes }),
  });
  return data;
}

export async function fetchChainDetail(
  srcIp: string,
  hours = 72,
): Promise<{
  src_ip: string;
  chain_count: number;
  chains: AttackChain[];
  compromised: CompromisedAsset[];
  impact: ImpactScope | null;
}> {
  const { data } = await client.get(`/correlation/chains/${encodeURIComponent(srcIp)}`, {
    params: { hours },
  });
  return data;
}

export async function fetchImpact(srcIp: string, hours = 72): Promise<ImpactScope> {
  const { data } = await client.get<ImpactScope>(
    `/trace/impact/${encodeURIComponent(srcIp)}`,
    { params: { hours } },
  );
  return data;
}

export async function fetchCompromisedAssets(
  hours = 72,
): Promise<{ total: number; items: CompromisedAsset[]; note: string }> {
  const { data } = await client.get<{ total: number; items: CompromisedAsset[]; note: string }>(
    '/trace/compromised',
    { params: { hours } },
  );
  return data;
}

export async function fetchAttackTimeline(
  hours = 24,
  limit = 50,
): Promise<{
  items: Array<{
    id: string;
    time: string;
    stage: string;
    stage_label: string;
    rule_name?: string | null;
    severity?: Severity | null;
    risk_score: number;
    host?: string | null;
    src_ip?: string | null;
    count: number;
  }>;
}> {
  const { data } = await client.get('/trace/timeline', { params: { hours, limit } });
  return data;
}