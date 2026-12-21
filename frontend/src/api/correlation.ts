/** 关联分析与溯源 API：攻击链、路径、影响范围、失陷资产、攻击时间线。 */
import client from './client';
import { cleanParams } from './helpers';
import type {
  AttackChain,
  ChainListResult,
  CompromisedAsset,
  ImpactScope,
  Severity,
} from './types';

/** 攻击链列表。 */
export async function fetchAttackChains(
  hours: number,
  windowMinutes?: number,
): Promise<ChainListResult> {
  const { data } = await client.get<ChainListResult>('/correlation/chains', {
    params: cleanParams({ hours, window_minutes: windowMinutes }),
  });
  return data;
}

/** 单个攻击源的攻击链、路径与失陷判定。 */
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

/** 影响范围分析。 */
export async function fetchImpact(srcIp: string, hours = 72): Promise<ImpactScope> {
  const { data } = await client.get<ImpactScope>(
    `/trace/impact/${encodeURIComponent(srcIp)}`,
    { params: { hours } },
  );
  return data;
}

/** 疑似失陷资产列表。 */
export async function fetchCompromisedAssets(
  hours = 72,
): Promise<{ total: number; items: CompromisedAsset[]; note: string }> {
  const { data } = await client.get<{ total: number; items: CompromisedAsset[]; note: string }>(
    '/trace/compromised',
    { params: { hours } },
  );
  return data;
}

/** 攻击时间线。 */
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