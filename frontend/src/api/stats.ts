import client from './client';
import type {
  AnomalyResponse,
  ForecastResponse,
  GeoResponse,
  HealthResponse,
  OverviewResponse,
  RiskOverview,
  TimelineResponse,
} from './types';

export async function fetchHealth(): Promise<HealthResponse> {
  const { data } = await client.get<HealthResponse>('/health');
  return data;
}

export async function fetchOverview(hours: number): Promise<OverviewResponse> {
  const { data } = await client.get<OverviewResponse>('/stats/overview', {
    params: { hours },
  });
  return data;
}

export async function fetchTimeline(hours: number, interval: string): Promise<TimelineResponse> {
  const { data } = await client.get<TimelineResponse>('/stats/timeline', {
    params: { hours, interval },
  });
  return data;
}

export async function fetchGeo(hours: number, limit?: number): Promise<GeoResponse> {
  const { data } = await client.get<GeoResponse>('/stats/geo', {
    params: { hours, limit },
  });
  return data;
}

/** 返回安全评分、风险等级分布、风险最高的告警与资产。 */
export async function fetchRiskOverview(hours: number, top = 10): Promise<RiskOverview> {
  const { data } = await client.get<RiskOverview>('/stats/risk', {
    params: { hours, top },
  });
  return data;
}

export async function fetchForecast(
  hours: number,
  interval: string,
  steps = 6,
): Promise<ForecastResponse> {
  const { data } = await client.get<ForecastResponse>('/stats/forecast', {
    params: { hours, interval, steps },
  });
  return data;
}

export async function fetchAnomalyBaseline(hours = 168): Promise<AnomalyResponse> {
  const { data } = await client.get<AnomalyResponse>('/stats/anomaly', { params: { hours } });
  return data;
}